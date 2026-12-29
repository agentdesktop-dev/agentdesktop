use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
};

use anyhow::Context;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tracing::debug;

use crate::reconcile::ReconcilePlan;

#[derive(Deserialize, Serialize)]
struct MergeState {
    created: bool,
    before: Value,
    after: Value,
    /// The document as it was before management, kept for
    /// [`MergeOptions::owned`] values: `before` follows the user's edits.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    original: Option<Value>,
}

/// How an existing user file is parsed. The merged file is written as standard
/// JSON, or as YAML for a YAML file.
#[derive(Clone, Copy)]
pub(super) enum JsonFormat {
    Json,
    /// JSON with comments and trailing commas; they are not kept when the
    /// file is rewritten.
    Jsonc,
    /// YAML read and written through JSON's data model. Comments, anchors
    /// and key order are not kept when the file is rewritten.
    Yaml,
}

impl JsonFormat {
    fn parse(&self, contents: &[u8]) -> anyhow::Result<Value> {
        match self {
            Self::Json => Ok(serde_json::from_slice(contents)?),
            Self::Jsonc => {
                let contents = std::str::from_utf8(contents)?;
                // Normalize commented input to ordinary JSON when writing it.
                Ok(json5::from_str(contents.trim_start_matches('\u{feff}'))?)
            }
            Self::Yaml => {
                let contents = std::str::from_utf8(contents)?;
                let value: Value = agentdesktop_core::serdes::yamlviajson::from_str(
                    contents.trim_start_matches('\u{feff}'),
                )?;
                // A document holding only comments has nothing to keep.
                Ok(if value.is_null() { json!({}) } else { value })
            }
        }
    }

    fn serialize(&self, value: &Value) -> anyhow::Result<Vec<u8>> {
        let mut contents = match self {
            Self::Json | Self::Jsonc => serde_json::to_vec_pretty(value)?,
            Self::Yaml => agentdesktop_core::serdes::yamlviajson::to_string(value)?.into_bytes(),
        };
        if !contents.ends_with(b"\n") {
            contents.push(b'\n');
        }
        Ok(contents)
    }
}

pub(super) fn state_path(path: &Path) -> PathBuf {
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("settings.json");
    path.with_file_name(format!(".{name}.agentdesktop"))
}

/// An array in the managed document whose elements are identified by a key
/// (for example `providers[].name`), so a managed element replaces the element
/// with the same key rather than sitting next to it, and removal takes the
/// element out even if it was edited in place. `field: ""` names the document
/// root, for a file whose top level is an array.
#[derive(Clone, Copy)]
pub(super) struct KeyedArray {
    pub(super) field: &'static str,
    pub(super) keys: &'static [&'static str],
}

/// How a managed document is written into, and removed from, a user file.
#[derive(Clone, Copy)]
pub(super) struct MergeOptions {
    /// Mode of the file when the merge writes it (`plan_remove` keeps the
    /// file's current mode).
    pub(super) mode: u32,
    /// Arrays whose elements are identified by key. Elements of arrays not
    /// listed here are matched by full equality.
    pub(super) keyed_arrays: &'static [KeyedArray],
    /// Record actions without file content, for a file that holds secrets:
    /// the dry-run report then shows the action and the path only.
    pub(super) redact_diff: bool,
    /// How the existing file is parsed.
    pub(super) format: JsonFormat,
    /// JSON pointers to values managed as a whole, rather than merged
    /// additively; removal restores the user's original value.
    pub(super) replace_paths: &'static [&'static str],
    /// Values that belong to the policy, so an edit the user makes to one
    /// while it is managed is not taken as the user's own value: the value
    /// from before management comes back when the policy goes. The merge
    /// state then also keeps the document as it was before management.
    pub(super) owned: &'static [Owned],
}

/// A value [`MergeOptions::owned`] keeps for the policy.
#[derive(Clone, Copy)]
pub(super) enum Owned {
    /// The value at this JSON pointer, replaced as a whole like
    /// [`MergeOptions::replace_paths`]; edits to it are dropped.
    Value(&'static str),
    /// Each string member of the object at `object` that starts with
    /// `prefix`: a reference to managed content, such as a model role that
    /// names the managed provider. The user's references stay while the
    /// managed content does; when the policy goes, or the managed document
    /// sets no member of `object`, the user's earlier value comes back.
    References {
        object: &'static str,
        prefix: &'static str,
    },
}

impl Default for MergeOptions {
    fn default() -> Self {
        Self {
            mode: 0o644,
            keyed_arrays: &[],
            redact_diff: false,
            format: JsonFormat::Json,
            replace_paths: &[],
            owned: &[],
        }
    }
}

pub(super) fn plan_merge(
    path: &Path,
    state_path: &Path,
    managed: Value,
    legacy_owned: bool,
    description: &str,
    display_name: &str,
    plan: &ReconcilePlan,
) -> anyhow::Result<()> {
    plan_merge_with(
        path,
        state_path,
        managed,
        legacy_owned,
        description,
        display_name,
        MergeOptions::default(),
        plan,
    )
}

/// The managed values the previous merge left in the file (the sidecar's
/// `after` snapshot, the whole merged document as last written), so a
/// provider can tell whether an entry was written by it.
pub(super) fn managed_after(
    state_path: &Path,
    display_name: &str,
    plan: &ReconcilePlan,
) -> anyhow::Result<Option<Value>> {
    Ok(read_state(state_path, display_name, plan)?.map(|state| state.after))
}

#[allow(clippy::too_many_arguments)]
pub(super) fn plan_merge_with(
    path: &Path,
    state_path: &Path,
    managed: Value,
    legacy_owned: bool,
    description: &str,
    display_name: &str,
    options: MergeOptions,
    plan: &ReconcilePlan,
) -> anyhow::Result<()> {
    let existing = match plan.read(path) {
        Ok(contents) => Some(contents),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => {
            return Err(error)
                .with_context(|| format!("read {display_name} from {}", path.display()));
        }
    };
    let previous = read_state(state_path, display_name, plan)?;
    // A file that does not exist now is created by this merge, whatever an
    // older sidecar says: the user's earlier file is gone.
    let created = existing.is_none()
        || previous
            .as_ref()
            .map(|state| state.created)
            .unwrap_or(legacy_owned);

    // The file must have the managed document's shape at the root: an object,
    // or an array when the managed document is one.
    let empty_root = || {
        if managed.is_array() {
            json!([])
        } else {
            json!({})
        }
    };
    // An empty (or whitespace-only) file holds nothing to keep and is not a
    // conflict; the merge fills it. Comments or trailing commas are, unless
    // `options.format` accepts them: the file is rewritten as plain JSON, so
    // they would be lost silently.
    let mut combined = match existing.as_deref() {
        Some(contents) if contents.iter().all(u8::is_ascii_whitespace) => empty_root(),
        Some(contents) => match options.format.parse(contents) {
            Ok(value)
                if value.is_object() == managed.is_object()
                    && value.is_array() == managed.is_array() =>
            {
                value
            }
            Ok(_) | Err(_) => {
                plan.record(display_name, description, "conflict", path);
                return Ok(());
            }
        },
        None => empty_root(),
    };

    if let Some(previous) = previous.as_ref() {
        combined = rollback_overlay(&combined, &previous.before, &previous.after);
    } else if legacy_owned {
        combined = empty_root();
    }
    // Keyed elements are owned by key: whatever the file holds under a managed
    // key (edited or not) gives way to the managed element, and an element the
    // previous merge added under a key that is no longer managed goes away.
    for keyed in options.keyed_arrays {
        if let Some(previous) = previous.as_ref() {
            let added = keyed_added(keyed, &previous.before, &previous.after);
            remove_keyed(&mut combined, keyed, &added);
        }
        remove_keyed(&mut combined, keyed, &managed);
    }
    // The document before management; a state written without one predates
    // management of owned values, so its `before` is that document.
    let original = previous
        .as_ref()
        .map(|previous| previous.original.as_ref().unwrap_or(&previous.before));
    if let (Some(previous), Some(original)) = (previous.as_ref(), original) {
        // References to managed content are not kept while nothing provides it.
        let unprovided = |owned: &Owned| match owned {
            Owned::References { object, .. } => managed.pointer(object).is_none(),
            Owned::Value(_) => false,
        };
        for owned in options.owned.iter().filter(|owned| unprovided(owned)) {
            restore_owned(&mut combined, &previous.before, original, owned);
        }
    }
    let mut before = combined.clone();
    // An owned value edited while managed is still the policy's: the snapshot
    // keeps the value from before management.
    if let Some(original) = original {
        for owned in options.owned {
            if let Owned::Value(_) = owned {
                restore_owned(&mut before, original, original, owned);
            }
        }
    }
    let original = (!options.owned.is_empty()).then(|| original.unwrap_or(&before).clone());
    let owned_values = options.owned.iter().filter_map(|owned| match owned {
        Owned::Value(pointer) => Some(pointer),
        Owned::References { .. } => None,
    });
    // Snapshot the user's original values before replacing any owned subtree.
    for pointer in options.replace_paths.iter().chain(owned_values) {
        if managed.pointer(pointer).is_some()
            && let Some(existing) = combined.pointer_mut(pointer)
        {
            *existing = Value::Null;
        }
    }
    merge_overlay(&mut combined, managed);

    let contents = options
        .format
        .serialize(&combined)
        .with_context(|| format!("serialize merged {display_name}"))?;
    // An unchanged file that grants more than `options.mode` is rewritten
    // with the same bytes at that mode (the plan skips identical writes
    // otherwise).
    let looser = crate::reconcile::grants_beyond(path, options.mode);
    let action = match existing.as_deref() {
        Some(existing) if existing == contents && !looser => "unchanged",
        Some(_) => "update",
        None => "create",
    };
    record(
        plan,
        display_name,
        description,
        action,
        path,
        existing.as_deref(),
        Some(&contents),
        options.redact_diff,
    );

    if action != "unchanged" {
        plan.write_file(path, &contents, options.mode)?;
    }
    let mut state = serde_json::to_vec_pretty(&MergeState {
        created,
        before,
        after: combined,
        original,
    })
    .with_context(|| format!("serialize {display_name} merge state"))?;
    state.push(b'\n');
    plan.write_file(state_path, &state, 0o600)?;
    debug!(provider = display_name, action, path = %path.display(), "planned user settings merge");
    Ok(())
}

pub(super) fn plan_remove(
    path: &Path,
    state_path: &Path,
    description: &str,
    display_name: &str,
    plan: &ReconcilePlan,
) -> anyhow::Result<bool> {
    plan_remove_with(
        path,
        state_path,
        description,
        display_name,
        MergeOptions::default(),
        plan,
    )
}

/// `plan_remove` with keyed arrays and diff redaction; the file keeps its
/// current mode when it is rewritten.
pub(super) fn plan_remove_with(
    path: &Path,
    state_path: &Path,
    description: &str,
    display_name: &str,
    options: MergeOptions,
    plan: &ReconcilePlan,
) -> anyhow::Result<bool> {
    let Some(state) = read_state(state_path, display_name, plan)? else {
        return Ok(false);
    };
    let existing = match plan.read(path) {
        Ok(contents) => contents,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            plan.record(display_name, description, "unchanged", path);
            remove_file(state_path, display_name, plan)?;
            return Ok(true);
        }
        Err(error) => {
            return Err(error)
                .with_context(|| format!("read {display_name} from {}", path.display()));
        }
    };
    // The file must still have the shape the merge left (object or array); an
    // emptied file holds nothing of ours any more.
    if existing.iter().all(u8::is_ascii_whitespace) {
        if state.created {
            plan.record(display_name, description, "remove", path);
            plan.remove_file(path)
                .with_context(|| format!("remove {display_name} at {}", path.display()))?;
        } else {
            plan.record(display_name, description, "unchanged", path);
        }
        remove_file(state_path, display_name, plan)?;
        return Ok(true);
    }
    let settings = match options.format.parse(&existing) {
        Ok(value)
            if value.is_object() == state.after.is_object()
                && value.is_array() == state.after.is_array() =>
        {
            value
        }
        Ok(_) | Err(_) => {
            plan.record(display_name, description, "conflict", path);
            return Ok(true);
        }
    };
    let mut settings = rollback_overlay(&settings, &state.before, &state.after);
    // Owned values go back to what they were before management, even if they
    // were edited since.
    let original = state.original.as_ref().unwrap_or(&state.before);
    for owned in options.owned {
        restore_owned(&mut settings, &state.before, original, owned);
    }
    // Keyed elements the last merge added are removed by key, so an element
    // edited in place after the merge goes too.
    for keyed in options.keyed_arrays {
        let added = keyed_added(keyed, &state.before, &state.after);
        remove_keyed(&mut settings, keyed, &added);
        // An array the merge introduced (absent or empty before) and that is
        // now empty goes with it.
        if !keyed.field.is_empty()
            && state
                .before
                .get(keyed.field)
                .is_none_or(|value| value.as_array().is_some_and(Vec::is_empty))
            && settings
                .get(keyed.field)
                .and_then(Value::as_array)
                .is_some_and(Vec::is_empty)
            && let Some(object) = settings.as_object_mut()
        {
            object.remove(keyed.field);
        }
    }
    let empty = settings.as_object().is_some_and(serde_json::Map::is_empty)
        || settings.as_array().is_some_and(Vec::is_empty);
    let proposed = if state.created && empty {
        None
    } else {
        let contents = options
            .format
            .serialize(&settings)
            .with_context(|| format!("serialize {display_name} after removing managed values"))?;
        Some(contents)
    };
    let action = match proposed.as_deref() {
        None => "remove",
        Some(contents) if contents == existing => "unchanged",
        Some(_) => "update",
    };
    record(
        plan,
        display_name,
        description,
        action,
        path,
        Some(&existing),
        proposed.as_deref(),
        options.redact_diff,
    );
    if action == "remove" {
        plan.remove_file(path)
            .with_context(|| format!("remove {display_name} at {}", path.display()))?;
    } else if let Some(contents) = proposed
        && action == "update"
    {
        // The user's remaining content keeps the file's current mode: a file
        // that was owner-only (it may hold the user's own keys) stays so.
        plan.write_file(path, &contents, current_mode(path).unwrap_or(0o644))?;
    }
    remove_file(state_path, display_name, plan)?;
    debug!(provider = display_name, action, path = %path.display(), "planned removal of managed values from user settings");
    Ok(true)
}

fn read_state(
    path: &Path,
    display_name: &str,
    plan: &ReconcilePlan,
) -> anyhow::Result<Option<MergeState>> {
    match plan.read(path) {
        // The parse error names the position only: serde's message can quote
        // a value from the file, and the sidecar holds managed content (a
        // pairing value, a credential helper command).
        Ok(contents) => serde_json::from_slice(&contents)
            .map_err(|error| {
                anyhow::anyhow!(
                    "parse {display_name} merge state from {}: not a valid merge state (line {}, column {})",
                    path.display(),
                    error.line(),
                    error.column()
                )
            })
            .map(Some),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error)
            .with_context(|| format!("read {display_name} merge state from {}", path.display())),
    }
}

fn remove_file(path: &Path, display_name: &str, plan: &ReconcilePlan) -> anyhow::Result<()> {
    match plan.remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error)
            .with_context(|| format!("remove {display_name} merge state at {}", path.display())),
    }
}

fn merge_overlay(base: &mut Value, overlay: Value) {
    match (base, overlay) {
        (Value::Object(base), Value::Object(overlay)) => {
            for (key, value) in overlay {
                merge_overlay(base.entry(key).or_insert(Value::Null), value);
            }
        }
        (Value::Array(base), Value::Array(overlay)) => {
            for value in overlay {
                if !base.contains(&value) {
                    base.push(value);
                }
            }
        }
        (base, overlay) => *base = overlay,
    }
}

fn rollback_overlay(current: &Value, before: &Value, after: &Value) -> Value {
    rollback_value(Some(current), Some(before), Some(after)).unwrap_or_else(|| json!({}))
}

/// Puts the `owned` value(s) of `current` back to what they were before
/// management. A value comes from `original`, the document before
/// management. A reference takes the member's value in `before` (the last
/// snapshot, which follows the user's edits) when that is not a reference
/// itself, or else its value in `original`; a member neither had goes.
fn restore_owned(current: &mut Value, before: &Value, original: &Value, owned: &Owned) {
    match *owned {
        Owned::Value(pointer) => match original.pointer(pointer) {
            Some(value) => set_pointer(current, pointer, value.clone()),
            None => remove_pointer(current, original, pointer),
        },
        Owned::References { object, prefix } => {
            let is_reference =
                |value: &Value| value.as_str().is_some_and(|text| text.starts_with(prefix));
            let Some(members) = current.pointer_mut(object).and_then(Value::as_object_mut) else {
                return;
            };
            let member = |document: &Value, key: &str| {
                document
                    .pointer(object)
                    .and_then(Value::as_object)
                    .and_then(|members| members.get(key))
                    .cloned()
            };
            let references: Vec<String> = members
                .iter()
                .filter(|(_, value)| is_reference(value))
                .map(|(key, _)| key.clone())
                .collect();
            for key in references {
                let earlier = member(before, &key)
                    .filter(|value| !is_reference(value))
                    .or_else(|| member(original, &key));
                match earlier {
                    Some(value) => members.insert(key, value),
                    None => members.remove(&key),
                };
            }
            if members.is_empty() && original.pointer(object).is_none() {
                remove_pointer(current, original, object);
            }
        }
    }
}

fn pointer_tokens(pointer: &str) -> Vec<String> {
    pointer
        .split('/')
        .skip(1)
        .map(|token| token.replace("~1", "/").replace("~0", "~"))
        .collect()
}

fn pointer_of(tokens: &[String]) -> String {
    tokens
        .iter()
        .map(|token| format!("/{}", token.replace('~', "~0").replace('/', "~1")))
        .collect()
}

/// Sets the value at `pointer`, creating missing parent objects.
fn set_pointer(target: &mut Value, pointer: &str, value: Value) {
    let tokens = pointer_tokens(pointer);
    let Some((last, parents)) = tokens.split_last() else {
        *target = value;
        return;
    };
    let mut node = target;
    for token in parents {
        let Some(object) = node.as_object_mut() else {
            return;
        };
        node = object.entry(token.clone()).or_insert_with(|| json!({}));
    }
    if let Some(object) = node.as_object_mut() {
        object.insert(last.clone(), value);
    }
}

/// Removes the value at `pointer`, then any parent object left empty by it
/// that `before` did not have.
fn remove_pointer(target: &mut Value, before: &Value, pointer: &str) {
    let tokens = pointer_tokens(pointer);
    for depth in (1..=tokens.len()).rev() {
        let key = &tokens[depth - 1];
        let Some(parent) = target
            .pointer_mut(&pointer_of(&tokens[..depth - 1]))
            .and_then(Value::as_object_mut)
        else {
            return;
        };
        let leaf = depth == tokens.len();
        let emptied = parent
            .get(key)
            .and_then(Value::as_object)
            .is_some_and(serde_json::Map::is_empty)
            && before.pointer(&pointer_of(&tokens[..depth])).is_none();
        if leaf || emptied {
            parent.remove(key);
        } else {
            return;
        }
    }
}

fn rollback_value(
    current: Option<&Value>,
    before: Option<&Value>,
    after: Option<&Value>,
) -> Option<Value> {
    if current == after {
        return before.cloned();
    }
    if before == after {
        return current.cloned();
    }
    let current = current?;

    if let Some(current_object) = current.as_object()
        && before.is_none_or(Value::is_object)
        && after.is_none_or(Value::is_object)
    {
        let mut result = current_object.clone();
        let before_object = before.and_then(Value::as_object);
        let after_object = after.and_then(Value::as_object);
        let mut keys = BTreeSet::new();
        keys.extend(result.keys().cloned());
        keys.extend(
            before_object
                .into_iter()
                .flat_map(serde_json::Map::keys)
                .cloned(),
        );
        keys.extend(
            after_object
                .into_iter()
                .flat_map(serde_json::Map::keys)
                .cloned(),
        );
        for key in keys {
            match rollback_value(
                current_object.get(&key),
                before_object.and_then(|object| object.get(&key)),
                after_object.and_then(|object| object.get(&key)),
            ) {
                Some(value) => {
                    result.insert(key, value);
                }
                None => {
                    result.remove(&key);
                }
            }
        }
        return Some(Value::Object(result));
    }

    if let Some(current_array) = current.as_array()
        && before.is_none_or(Value::is_array)
        && after.is_none_or(Value::is_array)
    {
        let before = before
            .and_then(Value::as_array)
            .map_or(&[][..], Vec::as_slice);
        let after = after
            .and_then(Value::as_array)
            .map_or(&[][..], Vec::as_slice);
        // Additive merges keep the original array as a prefix. A replacement
        // must restore its order and duplicate entries, then retain user edits.
        if !after.starts_with(before) {
            let mut result = before.to_vec();
            let mut restored = before.to_vec();
            let mut added = current_array.clone();
            for value in after {
                if let Some(index) = restored.iter().position(|entry| entry == value) {
                    restored.remove(index);
                }
                if let Some(index) = added.iter().position(|entry| entry == value) {
                    added.remove(index);
                } else if let Some(index) = result.iter().position(|entry| entry == value) {
                    // Respect a user's removal of a retained original entry.
                    result.remove(index);
                }
            }
            for value in added {
                if let Some(index) = restored.iter().position(|entry| entry == &value) {
                    // An original entry restored by the user is already present.
                    restored.remove(index);
                } else {
                    result.push(value);
                }
            }
            return Some(Value::Array(result));
        }
        let mut result = current_array.clone();
        for added in after.iter().filter(|value| !before.contains(value)) {
            if let Some(index) = result.iter().position(|value| value == added) {
                result.remove(index);
            }
        }
        return Some(Value::Array(result));
    }

    Some(current.clone())
}

/// The mode bits of an existing file, on platforms that have them.
pub(super) fn current_mode(path: &Path) -> Option<u32> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(path)
            .ok()
            .map(|metadata| metadata.permissions().mode() & 0o777)
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        None
    }
}

#[allow(clippy::too_many_arguments)]
fn record(
    plan: &ReconcilePlan,
    display_name: &str,
    description: &str,
    action: &str,
    path: &Path,
    before: Option<&[u8]>,
    after: Option<&[u8]>,
    redact: bool,
) {
    if redact {
        plan.record_diff(display_name, description, action, path, None, None);
    } else {
        plan.record_diff(display_name, description, action, path, before, after);
    }
}

/// The key tuple of an array element, `None` when a key field is missing or
/// not a string (such an element is never matched by key).
fn element_key(keyed: &KeyedArray, element: &Value) -> Option<Vec<String>> {
    keyed
        .keys
        .iter()
        .map(|key| element.get(*key)?.as_str().map(str::to_owned))
        .collect()
}

/// The keyed array inside `document`: the field, or the document itself for
/// `field: ""`.
fn keyed_array<'a>(document: &'a Value, keyed: &KeyedArray) -> Option<&'a Vec<Value>> {
    if keyed.field.is_empty() {
        document.as_array()
    } else {
        document.get(keyed.field).and_then(Value::as_array)
    }
}

fn keyed_array_mut<'a>(document: &'a mut Value, keyed: &KeyedArray) -> Option<&'a mut Vec<Value>> {
    if keyed.field.is_empty() {
        document.as_array_mut()
    } else {
        document.get_mut(keyed.field).and_then(Value::as_array_mut)
    }
}

/// Remove from the keyed array of `document` every element whose key equals
/// the key of an element in the keyed array of `managed`.
fn remove_keyed(document: &mut Value, keyed: &KeyedArray, managed: &Value) {
    let managed_keys: Vec<Vec<String>> = keyed_array(managed, keyed)
        .into_iter()
        .flatten()
        .filter_map(|element| element_key(keyed, element))
        .collect();
    if managed_keys.is_empty() {
        return;
    }
    if let Some(elements) = keyed_array_mut(document, keyed) {
        elements.retain(|element| {
            element_key(keyed, element).is_none_or(|key| !managed_keys.contains(&key))
        });
    }
}

/// The document holding only the keyed elements the last merge added
/// (`after` minus `before`, by key).
fn keyed_added(keyed: &KeyedArray, before: &Value, after: &Value) -> Value {
    let before_keys: Vec<Vec<String>> = keyed_array(before, keyed)
        .into_iter()
        .flatten()
        .filter_map(|element| element_key(keyed, element))
        .collect();
    let added: Vec<Value> = keyed_array(after, keyed)
        .into_iter()
        .flatten()
        .filter(|element| {
            element_key(keyed, element).is_some_and(|key| !before_keys.contains(&key))
        })
        .cloned()
        .collect();
    if keyed.field.is_empty() {
        Value::Array(added)
    } else {
        json!({ keyed.field: added })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn managed() -> Value {
        json!({"env": {"MANAGED": "1"}})
    }

    #[test]
    fn an_empty_file_is_filled_not_a_conflict_and_a_comment_is_a_conflict() {
        let dir = tempfile::tempdir().unwrap();
        for contents in ["", "  \n"] {
            let path = dir.path().join("empty.json");
            let state = state_path(&path);
            std::fs::write(&path, contents).unwrap();
            let plan = ReconcilePlan::default();
            plan_merge(&path, &state, managed(), false, "settings", "Test", &plan).unwrap();
            assert!(!plan.has_conflicts(), "{}", plan.render());
            plan.apply().unwrap();
            let written: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
            assert_eq!(written, managed());
            // Emptied by hand afterwards: removal drops the sidecar and leaves
            // the user's (pre-existing) file.
            std::fs::write(&path, "").unwrap();
            let plan = ReconcilePlan::default();
            assert!(plan_remove(&path, &state, "settings", "Test", &plan).unwrap());
            plan.apply().unwrap();
            assert!(!state.exists());
            assert!(path.exists());
            std::fs::remove_file(&path).unwrap();
        }
        // A file the merge created and the user then emptied is removed whole.
        let path = dir.path().join("created.json");
        let state = state_path(&path);
        let plan = ReconcilePlan::default();
        plan_merge(&path, &state, managed(), false, "settings", "Test", &plan).unwrap();
        plan.apply().unwrap();
        std::fs::write(&path, "").unwrap();
        let plan = ReconcilePlan::default();
        assert!(plan_remove(&path, &state, "settings", "Test", &plan).unwrap());
        plan.apply().unwrap();
        assert!(!path.exists() && !state.exists());
        let path = dir.path().join("commented.json");
        std::fs::write(&path, "{\n  // a comment\n  \"env\": {}\n}\n").unwrap();
        let plan = ReconcilePlan::default();
        plan_merge(
            &path,
            &state_path(&path),
            managed(),
            false,
            "settings",
            "Test",
            &plan,
        )
        .unwrap();
        assert!(plan.has_conflicts(), "comments are not rewritten silently");
    }

    #[test]
    fn removal_refuses_a_file_whose_shape_changed_since_the_merge() {
        let dir = tempfile::tempdir().unwrap();
        for (managed, replaced) in [
            (json!({"env": {"MANAGED": "1"}}), "[]\n"),
            (json!([{"name": "agentdesktop"}]), "{}\n"),
        ] {
            let path = dir.path().join("shape.json");
            let state = state_path(&path);
            let plan = ReconcilePlan::default();
            let options = MergeOptions {
                keyed_arrays: &[KeyedArray {
                    field: "",
                    keys: &["name"],
                }],
                ..MergeOptions::default()
            };
            plan_merge_with(&path, &state, managed, false, "x", "Test", options, &plan).unwrap();
            plan.apply().unwrap();
            std::fs::write(&path, replaced).unwrap();
            let plan = ReconcilePlan::default();
            assert!(plan_remove_with(&path, &state, "x", "Test", options, &plan).unwrap());
            assert!(plan.has_conflicts(), "{}", plan.render());
            assert!(plan.apply().is_err());
            assert!(state.exists(), "a conflict keeps the sidecar");
            std::fs::remove_file(&path).unwrap();
            std::fs::remove_file(&state).unwrap();
        }
    }

    // Default options, as Claude Code and Claude Desktop use them.
    #[test]
    fn removal_keeps_the_file_mode_and_a_recreated_file_counts_as_created() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.json");
        let state = state_path(&path);
        // A user file that is owner-only stays owner-only after the managed
        // values are removed.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::write(&path, b"{\"env\":{\"USER\":\"keep\"}}\n").unwrap();
            let plan = ReconcilePlan::default();
            plan_merge(&path, &state, managed(), false, "settings", "Test", &plan).unwrap();
            plan.apply().unwrap();
            // The user tightens the mode after the merge (the default merge
            // writes 0644, as before); removal keeps what it finds.
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
            let plan = ReconcilePlan::default();
            assert!(plan_remove(&path, &state, "settings", "Test", &plan).unwrap());
            plan.apply().unwrap();
            assert_eq!(
                std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
            let remaining: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
            assert_eq!(remaining, json!({"env": {"USER": "keep"}}));
        }
        // The user's file existed at the first merge (not created by us); it
        // is then deleted and the next merge recreates it: removal deletes it.
        std::fs::write(&path, b"{\"env\":{\"USER\":\"keep\"}}\n").unwrap();
        let plan = ReconcilePlan::default();
        plan_merge(&path, &state, managed(), false, "settings", "Test", &plan).unwrap();
        plan.apply().unwrap();
        std::fs::remove_file(&path).unwrap();
        let plan = ReconcilePlan::default();
        plan_merge(&path, &state, managed(), false, "settings", "Test", &plan).unwrap();
        plan.apply().unwrap();
        let plan = ReconcilePlan::default();
        assert!(plan_remove(&path, &state, "settings", "Test", &plan).unwrap());
        plan.apply().unwrap();
        assert!(
            !path.exists(),
            "a file the merge recreated is removed whole"
        );
    }

    // --- Root-array support -------------------------------------------------
    //
    // A managed document that is itself a top-level array, keyed by `name` at
    // the document root (`field: ""`), used by the VS Code provider's
    // `chatLanguageModels.json`. Object-root callers (above) must keep
    // working unchanged.

    const ROOT_KEYED: &[KeyedArray] = &[KeyedArray {
        field: "",
        keys: &["name"],
    }];

    fn root_array_options() -> MergeOptions {
        MergeOptions {
            mode: 0o600,
            keyed_arrays: ROOT_KEYED,
            redact_diff: true,
            ..MergeOptions::default()
        }
    }

    #[test]
    fn root_array_merge_keeps_user_entries_and_replaces_managed_entry_by_key() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("chatLanguageModels.json");
        let state = state_path(&path);
        let options = root_array_options();

        let managed = json!([{"name": "agentdesktop", "vendor": "customendpoint"}]);
        let plan = ReconcilePlan::default();
        plan_merge_with(
            &path,
            &state,
            managed,
            false,
            "chat models",
            "Test",
            options,
            &plan,
        )
        .unwrap();
        plan.apply().unwrap();

        let mut document: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert!(document.is_array(), "managed document must stay an array");
        // The user hand-adds their own vendor entry.
        document
            .as_array_mut()
            .unwrap()
            .push(json!({"name": "user-vendor"}));
        std::fs::write(&path, serde_json::to_vec_pretty(&document).unwrap()).unwrap();

        // Re-apply with an edited managed entry: replaced by key, not
        // duplicated; the user's entry survives.
        let managed = json!([{"name": "agentdesktop", "vendor": "customendpoint", "apiType": "chat-completions"}]);
        let plan = ReconcilePlan::default();
        plan_merge_with(
            &path,
            &state,
            managed,
            false,
            "chat models",
            "Test",
            options,
            &plan,
        )
        .unwrap();
        plan.apply().unwrap();

        let after: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        let array = after.as_array().unwrap();
        assert_eq!(array.len(), 2, "{after}");
        assert!(array.iter().any(|entry| entry["name"] == "user-vendor"));
        let ours = array
            .iter()
            .find(|entry| entry["name"] == "agentdesktop")
            .unwrap();
        assert_eq!(ours["apiType"], "chat-completions");
    }

    #[test]
    fn root_array_removal_strips_the_managed_entry_by_key_and_deletes_when_empty_and_created() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("chatLanguageModels.json");
        let state = state_path(&path);
        let options = root_array_options();

        let managed = json!([{"name": "agentdesktop"}]);
        let plan = ReconcilePlan::default();
        plan_merge_with(
            &path,
            &state,
            managed,
            false,
            "chat models",
            "Test",
            options,
            &plan,
        )
        .unwrap();
        plan.apply().unwrap();
        assert!(path.exists());

        let plan = ReconcilePlan::default();
        assert!(plan_remove_with(&path, &state, "chat models", "Test", options, &plan).unwrap());
        plan.apply().unwrap();
        assert!(
            !path.exists(),
            "an empty root array we created must be deleted"
        );
    }

    #[test]
    fn root_array_removal_keeps_a_user_entry_and_the_files_mode() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("chatLanguageModels.json");
        let state = state_path(&path);
        let options = root_array_options();

        std::fs::write(&path, b"[{\"name\":\"user-vendor\"}]\n").unwrap();
        let plan = ReconcilePlan::default();
        plan_merge_with(
            &path,
            &state,
            json!([{"name": "agentdesktop"}]),
            false,
            "chat models",
            "Test",
            options,
            &plan,
        )
        .unwrap();
        plan.apply().unwrap();

        let plan = ReconcilePlan::default();
        assert!(plan_remove_with(&path, &state, "chat models", "Test", options, &plan).unwrap());
        plan.apply().unwrap();

        assert!(
            path.exists(),
            "a file we did not create must not be deleted"
        );
        let remaining: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(remaining, json!([{"name": "user-vendor"}]));
    }

    #[test]
    fn object_root_callers_are_unaffected_by_root_array_support() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.json");
        let state = state_path(&path);

        let plan = ReconcilePlan::default();
        plan_merge(&path, &state, managed(), false, "settings", "Test", &plan).unwrap();
        plan.apply().unwrap();
        let document: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert!(document.is_object(), "{document}");
        assert_eq!(document, json!({"env": {"MANAGED": "1"}}));

        let plan = ReconcilePlan::default();
        assert!(plan_remove(&path, &state, "settings", "Test", &plan).unwrap());
        plan.apply().unwrap();
        assert!(!path.exists());
    }

    #[test]
    fn a_non_array_file_is_a_conflict_when_the_managed_document_is_an_array() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("chatLanguageModels.json");
        let state = state_path(&path);
        std::fs::write(&path, b"42\n").unwrap();

        let plan = ReconcilePlan::default();
        plan_merge_with(
            &path,
            &state,
            json!([{"name": "agentdesktop"}]),
            false,
            "chat models",
            "Test",
            root_array_options(),
            &plan,
        )
        .unwrap();
        assert!(plan.has_conflicts(), "{}", plan.render());
        assert!(plan.apply().is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"42\n");
    }

    // --- No-op writes skipped --------------------------------------------------

    #[test]
    #[cfg(unix)]
    fn a_looser_mode_with_identical_bytes_is_recorded_as_update_and_tightened() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("chatLanguageModels.json");
        let state = state_path(&path);
        let options = root_array_options(); // mode 0600

        let managed = json!([{"name": "agentdesktop"}]);
        let plan = ReconcilePlan::default();
        plan_merge_with(
            &path,
            &state,
            managed.clone(),
            false,
            "chat models",
            "Test",
            options,
            &plan,
        )
        .unwrap();
        plan.apply().unwrap();

        // VS Code (or another program) saves the file at a looser mode.
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o664)).unwrap();

        let plan = ReconcilePlan::default();
        plan_merge_with(
            &path,
            &state,
            managed,
            false,
            "chat models",
            "Test",
            options,
            &plan,
        )
        .unwrap();
        assert!(
            plan.render().contains("UPDATE"),
            "a file looser than the planned mode must be treated as an update, \
             not unchanged: {}",
            plan.render()
        );
        plan.apply().unwrap();

        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "the loosened file must be tightened");
    }

    fn yaml_options() -> MergeOptions {
        MergeOptions {
            format: JsonFormat::Yaml,
            ..MergeOptions::default()
        }
    }

    fn read_yaml(path: &Path) -> Value {
        let contents = std::fs::read_to_string(path).unwrap();
        agentdesktop_core::serdes::yamlviajson::from_str(&contents).unwrap()
    }

    #[test]
    fn yaml_merge_keeps_user_values_and_removal_restores_them() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.yml");
        let state = state_path(&path);
        std::fs::write(
            &path,
            "# A comment the rewrite does not keep.\n\
             theme:\n  dark: titanium\n\
             collab:\n  autoStart: \"off\"   # a string, not a boolean\n\
             roles:\n  default: personal/model\n  plan: personal/planner\n\
             limits: [1, 2]\n",
        )
        .unwrap();
        let original = read_yaml(&path);
        assert_eq!(original["collab"]["autoStart"], "off");

        let managed = json!({"roles": {"default": "managed/model"}, "managed": {"enabled": true}});
        let plan = ReconcilePlan::default();
        plan_merge_with(
            &path,
            &state,
            managed,
            false,
            "settings",
            "Test",
            yaml_options(),
            &plan,
        )
        .unwrap();
        assert!(!plan.has_conflicts(), "{}", plan.render());
        plan.apply().unwrap();

        let written = std::fs::read_to_string(&path).unwrap();
        assert!(
            !written.trim_start().starts_with('{'),
            "written as YAML: {written}"
        );
        let merged = read_yaml(&path);
        assert_eq!(merged["roles"]["default"], "managed/model");
        assert_eq!(merged["roles"]["plan"], "personal/planner");
        assert_eq!(merged["managed"]["enabled"], true);
        assert_eq!(merged["theme"], original["theme"]);
        assert_eq!(merged["limits"], original["limits"]);
        // A string that reads as a YAML 1.1 boolean must stay a quoted string.
        assert_eq!(merged["collab"]["autoStart"], "off");
        assert!(
            written.contains("\"off\"") || written.contains("'off'"),
            "{written}"
        );

        // A second merge of the same document changes nothing.
        let managed = json!({"roles": {"default": "managed/model"}, "managed": {"enabled": true}});
        let repeated = ReconcilePlan::default();
        plan_merge_with(
            &path,
            &state,
            managed,
            false,
            "settings",
            "Test",
            yaml_options(),
            &repeated,
        )
        .unwrap();
        assert!(
            repeated.render().contains("Summary: 0 changes"),
            "{}",
            repeated.render()
        );

        let removal = ReconcilePlan::default();
        plan_remove_with(&path, &state, "settings", "Test", yaml_options(), &removal).unwrap();
        removal.apply().unwrap();
        assert_eq!(read_yaml(&path), original);
        assert!(!state.exists());
    }

    #[test]
    fn yaml_merge_fills_a_comment_only_file_and_refuses_an_invalid_one() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("models.yml");
        let state = state_path(&path);
        std::fs::write(&path, "# nothing configured yet\n").unwrap();
        let plan = ReconcilePlan::default();
        plan_merge_with(
            &path,
            &state,
            managed(),
            false,
            "models",
            "Test",
            yaml_options(),
            &plan,
        )
        .unwrap();
        assert!(!plan.has_conflicts(), "{}", plan.render());
        plan.apply().unwrap();
        assert_eq!(read_yaml(&path), managed());

        for invalid in ["providers: [unclosed\n", "- a list\n- at the root\n"] {
            let path = dir.path().join("invalid.yml");
            std::fs::write(&path, invalid).unwrap();
            let plan = ReconcilePlan::default();
            plan_merge_with(
                &path,
                &state_path(&path),
                managed(),
                false,
                "models",
                "Test",
                yaml_options(),
                &plan,
            )
            .unwrap();
            assert!(plan.has_conflicts(), "{invalid:?}: {}", plan.render());
            plan.apply().expect_err("a conflicting plan is not applied");
            assert_eq!(std::fs::read_to_string(&path).unwrap(), invalid);
        }
    }

    /// Merges `managed` (or removes the policy) and returns the action.
    fn reconcile_owned(path: &Path, managed: Option<Value>, options: MergeOptions) -> String {
        let plan = ReconcilePlan::default();
        match managed {
            Some(managed) => plan_merge_with(
                path,
                &state_path(path),
                managed,
                false,
                "settings",
                "Test",
                options,
                &plan,
            )
            .unwrap(),
            None => {
                plan_remove_with(path, &state_path(path), "settings", "Test", options, &plan)
                    .unwrap();
            }
        }
        let rendered = plan.render();
        plan.apply().unwrap();
        rendered
    }

    fn read_json(path: &Path) -> Value {
        serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
    }

    #[test]
    fn an_owned_value_drops_edits_and_cleanup_restores_the_original() {
        const OPTIONS: MergeOptions = MergeOptions {
            mode: 0o644,
            keyed_arrays: &[],
            redact_diff: false,
            format: JsonFormat::Json,
            replace_paths: &[],
            owned: &[Owned::Value("/providers/managed")],
        };
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.json");
        let original = json!({"providers": {"managed": {"old": true}, "mine": {"url": "u"}}});
        std::fs::write(&path, original.to_string()).unwrap();
        let managed = || json!({"providers": {"managed": {"url": "gateway"}}});

        reconcile_owned(&path, Some(managed()), OPTIONS);
        assert_eq!(
            read_json(&path)["providers"]["managed"],
            json!({"url": "gateway"})
        );

        let mut edited = read_json(&path);
        edited["providers"]["managed"]["extra"] = json!("edit");
        std::fs::write(&path, edited.to_string()).unwrap();
        reconcile_owned(&path, Some(managed()), OPTIONS);
        assert_eq!(
            read_json(&path)["providers"]["managed"],
            json!({"url": "gateway"})
        );
        let rendered = reconcile_owned(&path, Some(managed()), OPTIONS);
        assert!(rendered.contains("Summary: 0 changes"), "{rendered}");

        // An edit made after the last merge is dropped on cleanup too.
        let mut edited = read_json(&path);
        edited["providers"]["managed"]["extra"] = json!("edit");
        std::fs::write(&path, edited.to_string()).unwrap();
        reconcile_owned(&path, None, OPTIONS);
        assert_eq!(read_json(&path), original);
    }

    #[test]
    fn owned_references_are_the_users_until_the_policy_goes() {
        const OPTIONS: MergeOptions = MergeOptions {
            mode: 0o644,
            keyed_arrays: &[],
            redact_diff: false,
            format: JsonFormat::Json,
            replace_paths: &[],
            owned: &[Owned::References {
                object: "/roles",
                prefix: "managed/",
            }],
        };
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.json");
        let original = json!({"roles": {"default": "mine/a", "vision": "mine/b"}});
        std::fs::write(&path, original.to_string()).unwrap();
        let managed = || json!({"roles": {"default": "managed/x"}});

        reconcile_owned(&path, Some(managed()), OPTIONS);
        let mut edited = read_json(&path);
        edited["roles"]["vision"] = json!("managed/y");
        edited["roles"]["extra"] = json!("managed/z");
        std::fs::write(&path, edited.to_string()).unwrap();

        // The user's references stay across any number of merges.
        for _ in 0..2 {
            reconcile_owned(&path, Some(managed()), OPTIONS);
            assert_eq!(read_json(&path), edited);
        }
        let rendered = reconcile_owned(&path, Some(managed()), OPTIONS);
        assert!(rendered.contains("Summary: 0 changes"), "{rendered}");

        // A managed document without the object takes them out.
        reconcile_owned(&path, Some(json!({"other": true})), OPTIONS);
        assert_eq!(
            read_json(&path),
            json!({"roles": {"default": "mine/a", "vision": "mine/b"}, "other": true})
        );

        reconcile_owned(&path, Some(managed()), OPTIONS);
        let mut edited = read_json(&path);
        edited["roles"]["vision"] = json!("managed/y");
        std::fs::write(&path, edited.to_string()).unwrap();
        reconcile_owned(&path, None, OPTIONS);
        assert_eq!(read_json(&path), original);
    }

    #[test]
    fn the_state_keeps_the_original_only_for_owned_values() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.json");
        reconcile_owned(&path, Some(json!({"a": 1})), MergeOptions::default());
        let state = read_json(&state_path(&path));
        assert!(state.get("original").is_none(), "{state}");

        let options = MergeOptions {
            owned: &[Owned::Value("/a")],
            ..MergeOptions::default()
        };
        reconcile_owned(&path, Some(json!({"a": 2})), options);
        let state = read_json(&state_path(&path));
        assert_eq!(state["original"], json!({}));
    }
}
