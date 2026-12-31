//! Assigning named daemon configurations to devices with CEL selectors.
//!
//! The assignments file, or a stored revision in database mode, lists named
//! configurations in order, each with a CEL expression over two variables,
//! `device` and `user`. A device gets the configuration of the first
//! assignment whose expression evaluates to `true`, and the default
//! configuration (named [`DEFAULT_NAME`]) when none does. An expression that
//! fails, for example because it reads a key the device does not have, does
//! not match. Fields `device` and `user` do not have are rejected when the
//! file is loaded; other failures are logged.

use std::{
    collections::{BTreeMap, HashSet},
    path::PathBuf,
    sync::{
        Arc, LazyLock,
        atomic::{AtomicBool, Ordering},
    },
};

use agentdesktop_proto::fleet::Hello;
use anyhow::{Context as _, anyhow, bail};
use cel::{
    Context, Env, ExecutionError, IdedExpr, Program, Value,
    common::ast::{EntryExpr, Expr, LiteralValue, MapExpr, StructExpr, operators::OPT_SELECT},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tracing::{debug, warn};

use crate::database::DevicePrincipal;

/// Name of the configuration a device gets when it matches no assignment.
pub const DEFAULT_NAME: &str = "default";
/// The most assignments one file or stored revision may hold.
pub const MAX_ASSIGNMENTS: usize = 256;
const MAX_NAME_CHARS: usize = 63;
/// The variables a selector may read.
const VARIABLES: [&str; 2] = ["device", "user"];

static ENV: LazyLock<Arc<Env>> = LazyLock::new(|| Arc::new(Env::stdlib()));

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct AssignmentsFile {
    /// `None` also for `assignments:` with nothing under it, as left by
    /// removing or commenting out the last entry.
    #[serde(default)]
    assignments: Option<Vec<AssignmentEntry>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct AssignmentEntry {
    name: String,
    #[serde(rename = "match")]
    selector: String,
    path: PathBuf,
}

/// One entry of the assignments file, with its selector compiled and its
/// configuration path as written (relative paths are resolved by the caller).
pub struct AssignmentSpec {
    pub name: String,
    pub selector: Selector,
    pub path: PathBuf,
}

/// Parses and checks an assignments file: unique, well-formed names other
/// than [`DEFAULT_NAME`], and selectors that compile and only read `device`
/// and `user`. An empty file has no assignments.
pub fn parse(contents: &str) -> anyhow::Result<Vec<AssignmentSpec>> {
    let file: Option<AssignmentsFile> = agentdesktop_core::serdes::yamlviajson::from_str(contents)
        .context("parse daemon configuration assignments")?;
    let entries = file.and_then(|file| file.assignments).unwrap_or_default();
    let entries = entries
        .into_iter()
        .map(|entry| (entry.name, entry.selector, entry.path))
        .collect();
    Ok(compile(entries)?
        .into_iter()
        .map(|(name, selector, path)| AssignmentSpec {
            name,
            selector,
            path,
        })
        .collect())
}

/// Checks the name and compiles the selector of each `(name, match, _)`, as
/// described for [`parse`], keeping the order.
pub fn compile<T>(entries: Vec<(String, String, T)>) -> anyhow::Result<Vec<(String, Selector, T)>> {
    if entries.len() > MAX_ASSIGNMENTS {
        bail!("at most {MAX_ASSIGNMENTS} assignments are allowed");
    }
    let mut names = HashSet::new();
    entries
        .into_iter()
        .map(|(name, selector, configuration)| {
            validate_name(&name)?;
            if !names.insert(name.clone()) {
                bail!("assignment {name:?} is listed more than once");
            }
            let selector = Selector::compile(&selector)
                .with_context(|| format!("assignment {name:?} has an invalid match"))?;
            Ok((name, selector, configuration))
        })
        .collect()
}

fn validate_name(name: &str) -> anyhow::Result<()> {
    let bytes = name.as_bytes();
    let well_formed = !bytes.is_empty()
        && bytes.len() <= MAX_NAME_CHARS
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
        && bytes[0].is_ascii_alphanumeric()
        && bytes[bytes.len() - 1].is_ascii_alphanumeric();
    if !well_formed {
        bail!(
            "assignment name {name:?} must be 1 to {MAX_NAME_CHARS} letters, digits, '.', '_' or '-', starting and ending with a letter or digit"
        );
    }
    if name == DEFAULT_NAME {
        bail!("assignment name {DEFAULT_NAME:?} is reserved for the default configuration");
    }
    Ok(())
}

/// A compiled CEL expression that selects devices.
pub struct Selector {
    source: String,
    program: Program,
    reads_user: bool,
    /// Whether a failure that is more than a missing key was logged, so it
    /// is logged once per loaded selector rather than once per device.
    warned: AtomicBool,
}

impl Selector {
    pub fn compile(source: &str) -> anyhow::Result<Self> {
        let program = ENV.compile(source).map_err(|error| anyhow!("{error}"))?;
        if let Some(unknown) = program
            .references()
            .variables()
            .into_iter()
            .find(|variable| !VARIABLES.contains(variable))
        {
            bail!("unknown variable {unknown:?}; a match can use `device` and `user`");
        }
        if let Some((variable, field)) = unknown_field(program.expression(), &mut Vec::new()) {
            let fields = if variable == "device" {
                DEVICE_FIELDS.as_slice()
            } else {
                USER_FIELDS.as_slice()
            };
            bail!(
                "`{variable}` has no field {field:?}; it has {}",
                fields.join(", ")
            );
        }
        Ok(Self {
            source: source.to_owned(),
            reads_user: program.references().has_variable("user"),
            program,
            warned: AtomicBool::new(false),
        })
    }

    pub fn source(&self) -> &str {
        &self.source
    }

    /// Whether the expression reads `user`, which can change while a device
    /// stays connected.
    pub fn reads_user(&self) -> bool {
        self.reads_user
    }

    /// Whether the expression evaluates to `true` for the device. Any other
    /// value, or an error, is no match. A key the device does not have, such
    /// as a label it does not report, is expected; any other failure likely
    /// means a mistake in the selector, and is logged as a warning once.
    pub fn matches(&self, facts: &DeviceFacts) -> bool {
        let mut context = Context::with_env(ENV.clone());
        context.add_variable_from_value("device", facts.device.clone());
        context.add_variable_from_value("user", facts.user.clone());
        match self.program.execute(&context) {
            Ok(Value::Bool(matched)) => matched,
            Ok(other) => {
                if !self.warned.swap(true, Ordering::Relaxed) {
                    warn!(selector = %self.source, value = ?other, "selector did not return a boolean; it matches no device");
                }
                false
            }
            Err(error @ ExecutionError::NoSuchKey(_)) => {
                debug!(selector = %self.source, %error, "selector read a missing key; no match");
                false
            }
            Err(error) => {
                if !self.warned.swap(true, Ordering::Relaxed) {
                    warn!(selector = %self.source, %error, "selector failed; it does not match devices it fails on");
                } else {
                    debug!(selector = %self.source, %error, "selector failed; no match");
                }
                false
            }
        }
    }
}

/// The fields of `device` and `user`, as [`DeviceFacts`] builds them.
const DEVICE_FIELDS: [&str; 8] = [
    "id",
    "hostname",
    "os",
    "architecture",
    "agentVersion",
    "labels",
    "bucket",
    "claims",
];
const USER_FIELDS: [&str; 3] = ["issuer", "subject", "claims"];

/// The first field read from `device` or `user` that they do not have, as
/// `device.hostnme`, `has(device.hostnme)` or `device.?hostnme`. `bound`
/// holds the comprehension variables in scope, which may hide either.
fn unknown_field(expr: &IdedExpr, bound: &mut Vec<String>) -> Option<(&'static str, String)> {
    fn check(operand: &IdedExpr, field: &str, bound: &[String]) -> Option<(&'static str, String)> {
        let Expr::Ident(variable) = &operand.expr else {
            return None;
        };
        if bound.iter().any(|name| name == variable) {
            return None;
        }
        let (variable, fields) = match variable.as_str() {
            "device" => ("device", DEVICE_FIELDS.as_slice()),
            "user" => ("user", USER_FIELDS.as_slice()),
            _ => return None,
        };
        (!fields.contains(&field)).then(|| (variable, field.to_owned()))
    }
    match &expr.expr {
        Expr::Select(select) => check(&select.operand, &select.field, bound)
            .or_else(|| unknown_field(&select.operand, bound)),
        Expr::Call(call) => {
            if call.func_name == OPT_SELECT
                && let [operand, field] = call.args.as_slice()
                && let Expr::Literal(LiteralValue::String(field)) = &field.expr
                && let Some(unknown) = check(operand, field.inner(), bound)
            {
                return Some(unknown);
            }
            call.target
                .iter()
                .map(|target| target.as_ref())
                .chain(&call.args)
                .find_map(|argument| unknown_field(argument, bound))
        }
        Expr::Comprehension(comprehension) => {
            if let Some(unknown) = unknown_field(&comprehension.iter_range, bound)
                .or_else(|| unknown_field(&comprehension.accu_init, bound))
            {
                return Some(unknown);
            }
            let scope = bound.len();
            bound.push(comprehension.iter_var.clone());
            bound.extend(comprehension.iter_var2.clone());
            bound.push(comprehension.accu_var.clone());
            let unknown = [
                &comprehension.loop_cond,
                &comprehension.loop_step,
                &comprehension.result,
            ]
            .into_iter()
            .find_map(|part| unknown_field(part, bound));
            bound.truncate(scope);
            unknown
        }
        Expr::List(list) => list
            .elements
            .iter()
            .find_map(|element| unknown_field(element, bound)),
        Expr::Map(MapExpr { entries }) | Expr::Struct(StructExpr { entries, .. }) => {
            entries.iter().find_map(|entry| match &entry.expr {
                EntryExpr::MapEntry(entry) => {
                    unknown_field(&entry.key, bound).or_else(|| unknown_field(&entry.value, bound))
                }
                EntryExpr::StructField(field) => unknown_field(&field.value, bound),
            })
        }
        Expr::Unspecified | Expr::Ident(_) | Expr::Literal(_) => None,
    }
}

/// What a selector knows about a device: its `Hello`, its certificate and
/// enrollment, and the user signed in on it.
pub struct DeviceFacts {
    device: Value,
    user: Value,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct DeviceVariable<'a> {
    id: &'a str,
    hostname: &'a str,
    os: &'a str,
    architecture: &'a str,
    agent_version: &'a str,
    labels: BTreeMap<&'a str, &'a str>,
    bucket: i64,
    claims: &'a serde_json::Map<String, serde_json::Value>,
}

#[derive(Serialize)]
struct UserVariable<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    issuer: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    subject: Option<&'a str>,
    claims: &'a serde_json::Map<String, serde_json::Value>,
}

impl DeviceFacts {
    /// `device_id` is the one from the device certificate, which
    /// `check_hello` already compared with the `Hello`.
    pub fn new(device_id: &str, hello: &Hello, principal: &DevicePrincipal) -> Self {
        let no_claims = serde_json::Map::new();
        let device = DeviceVariable {
            id: device_id,
            hostname: &hello.hostname,
            os: &hello.os,
            architecture: &hello.architecture,
            agent_version: &hello.agent_version,
            labels: hello
                .labels
                .iter()
                .map(|(key, value)| (key.as_str(), value.as_str()))
                .collect(),
            bucket: bucket(device_id),
            claims: principal
                .enrollment_token
                .as_ref()
                .map_or(&no_claims, |token| &token.claims),
        };
        let user = match &principal.user {
            Some(user) => UserVariable {
                issuer: Some(&user.issuer),
                subject: Some(&user.subject),
                claims: &user.idp_claims,
            },
            None => UserVariable {
                issuer: None,
                subject: None,
                claims: &no_claims,
            },
        };
        Self {
            device: to_value("device", &device),
            user: to_value("user", &user),
        }
    }
}

fn to_value(name: &str, value: &impl Serialize) -> Value {
    cel::to_value(value).unwrap_or_else(|error| {
        // Not expected: the values are strings, numbers and JSON claims.
        tracing::warn!(variable = name, %error, "could not build selector variable");
        Value::Null
    })
}

/// A stable number from 0 to 99 for the device, for percentage rollouts:
/// `device.bucket < 10` selects about 10% of devices, and a device selected
/// at 10% stays selected at 20%.
pub fn bucket(device_id: &str) -> i64 {
    let digest = Sha256::digest(device_id.as_bytes());
    let prefix = u64::from_be_bytes(digest[..8].try_into().expect("SHA-256 has 32 bytes"));
    (prefix % 100) as i64
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;
    use crate::{enrollment_token::EnrollmentToken, oidc::EnrolledUser};

    fn hello(labels: &[(&str, &str)]) -> Hello {
        Hello {
            device_id: "device-1".into(),
            hostname: "build-mac-01".into(),
            os: "macos".into(),
            architecture: "aarch64".into(),
            agent_version: "0.8.2".into(),
            labels: labels
                .iter()
                .map(|(key, value)| (key.to_string(), value.to_string()))
                .collect::<HashMap<_, _>>(),
        }
    }

    fn claims(value: serde_json::Value) -> serde_json::Map<String, serde_json::Value> {
        value.as_object().expect("claims object").clone()
    }

    fn token_device() -> DevicePrincipal {
        DevicePrincipal {
            user: None,
            enrollment_token: Some(EnrollmentToken {
                issuer: "https://mdm.example.com".into(),
                id: "token-1".into(),
                claims: claims(serde_json::json!({"department": "Engineering", "fleet": 3})),
            }),
        }
    }

    fn signed_in_device() -> DevicePrincipal {
        DevicePrincipal {
            user: Some(EnrolledUser {
                issuer: "https://idp.example.com".into(),
                subject: "user-1".into(),
                idp_claims: claims(serde_json::json!({
                    "email": "dev@example.com",
                    "groups": ["engineering", "pilot"]
                })),
            }),
            enrollment_token: None,
        }
    }

    fn matches(source: &str, facts: &DeviceFacts) -> bool {
        Selector::compile(source).expect("compile").matches(facts)
    }

    #[test]
    fn selectors_read_the_device_and_its_user() {
        let facts = DeviceFacts::new(
            "device-1",
            &hello(&[("department", "Engineering"), ("ring", "pilot")]),
            &token_device(),
        );
        assert!(matches(r#"device.id == "device-1""#, &facts));
        assert!(matches(r#"device.hostname.startsWith("build-")"#, &facts));
        assert!(matches(
            r#"device.os == "macos" && device.architecture == "aarch64""#,
            &facts
        ));
        assert!(matches(r#"device.agentVersion == "0.8.2""#, &facts));
        assert!(matches(r#"device.labels.ring == "pilot""#, &facts));
        assert!(matches(
            r#"device.labels.?department.orValue("") in ["Engineering", "Platform"]"#,
            &facts
        ));
        assert!(matches(
            r#"device.claims.department == "Engineering""#,
            &facts
        ));
        assert!(matches("device.claims.fleet == 3", &facts));
        assert!(matches(
            &format!("device.bucket == {}", bucket("device-1")),
            &facts
        ));
        // No user signed in: `user` has empty claims and no subject.
        assert!(matches("!has(user.subject) && user.claims == {}", &facts));

        let facts = DeviceFacts::new("device-1", &hello(&[]), &signed_in_device());
        assert!(matches(r#""pilot" in user.claims.groups"#, &facts));
        assert!(matches(
            r#"user.claims.email.endsWith("@example.com")"#,
            &facts
        ));
        assert!(matches(
            r#"user.issuer == "https://idp.example.com""#,
            &facts
        ));
        assert!(matches(r#"user.subject == "user-1""#, &facts));
        assert!(matches("device.claims == {}", &facts));
    }

    #[test]
    fn missing_keys_errors_and_non_booleans_do_not_match() {
        let facts = DeviceFacts::new("device-1", &hello(&[]), &token_device());
        assert!(!matches(r#"device.labels.ring == "pilot""#, &facts));
        assert!(!matches(r#""pilot" in user.claims.groups"#, &facts));
        assert!(!matches(r#"user.subject == "user-1""#, &facts));
        assert!(!matches("device.hostname", &facts));
        assert!(!matches("1 / 0 == 1", &facts));
        assert!(matches(
            r#"device.labels.?ring.orValue("stable") == "stable""#,
            &facts
        ));
    }

    #[test]
    fn selectors_are_checked_when_loaded() {
        let error = |source: &str| match Selector::compile(source) {
            Ok(_) => panic!("{source:?} should not compile"),
            Err(error) => error.to_string(),
        };
        assert!(error("device.hostname ==").contains("Syntax error"));
        assert!(error(r#"devise.hostname == "x""#).contains(r#"unknown variable "devise""#));
        assert!(error("request.path == '/'").contains("unknown variable"));
        // Comprehension variables are not free variables.
        assert!(Selector::compile(r#"device.labels.exists(key, key == "ring")"#).is_ok());

        // Fields `device` and `user` do not have, however they are read.
        for (source, field) in [
            (
                r#"device.hostnme == "x""#,
                r#"`device` has no field "hostnme""#,
            ),
            ("has(user.email)", r#"`user` has no field "email""#),
            (r#"device.?hostnme.orValue("") == "x""#, "hostnme"),
            (
                r#"device.labels.ring == "a" || device.lables.ring == "a""#,
                "lables",
            ),
            (r#"[1].exists(x, device.Labels.size() > x)"#, "Labels"),
            (r#"{"a": user.claim}.size() == 1"#, "claim"),
        ] {
            let message = error(source);
            assert!(message.contains(field), "{source:?}: {message}");
        }
        assert!(error("device.hostnme == 'x'").contains("hostname, os"));
        // Keys of labels and claims are not checked, and a comprehension
        // variable may hide `device`.
        assert!(
            Selector::compile(r#"device.claims.anything == 1 && has(user.claims.groups)"#).is_ok()
        );
        assert!(Selector::compile(r#"[{"x": 1}].exists(device, device.x == 1)"#).is_ok());
    }

    #[test]
    fn a_failing_selector_is_reported_once_and_a_missing_key_is_not() {
        let facts = DeviceFacts::new("device-1", &hello(&[]), &token_device());
        for source in [
            r#"device.os.startWith("mac")"#,
            // The claim is a uint, which does not add to an int.
            "device.claims.fleet + 1 > 3",
            "device.hostname",
        ] {
            let selector = Selector::compile(source).expect("compile");
            assert!(!selector.matches(&facts), "{source:?}");
            assert!(selector.warned.load(Ordering::Relaxed), "{source:?}");
            assert!(!selector.matches(&facts), "{source:?}");
        }
        let selector = Selector::compile(r#"device.labels.ring == "pilot""#).expect("compile");
        assert!(!selector.matches(&facts));
        assert!(!selector.warned.load(Ordering::Relaxed));
    }

    #[test]
    fn the_file_needs_unique_valid_names_and_valid_matches() {
        let specs = parse(
            r#"
assignments:
  - name: build-mac-01
    match: device.hostname == "build-mac-01"
    path: devices/build-mac-01.yaml
  - name: next
    match: device.bucket < 10
    path: daemon.next.yaml
"#,
        )
        .expect("valid assignments");
        assert_eq!(
            specs
                .iter()
                .map(|spec| spec.name.as_str())
                .collect::<Vec<_>>(),
            ["build-mac-01", "next"]
        );
        assert_eq!(specs[1].selector.source(), "device.bucket < 10");
        assert_eq!(specs[1].path, PathBuf::from("daemon.next.yaml"));
        assert!(parse("{}\n").expect("empty mapping").is_empty());
        // Removing or commenting out the last entry rolls back to the default.
        for empty in [
            "",
            "\n",
            "# no assignments\n",
            "assignments:\n",
            "assignments:\n#  - name: pilot\n#    match: 'true'\n#    path: a.yaml\n",
            "assignments: null\n",
        ] {
            assert!(
                parse(empty).expect("no assignments").is_empty(),
                "{empty:?}"
            );
        }
        assert!(
            parse("assignments: []\n")
                .expect("no assignments")
                .is_empty()
        );

        let error = |contents: &str| match parse(contents) {
            Ok(_) => panic!("{contents:?} should be rejected"),
            Err(error) => format!("{error:#}"),
        };
        let one = |name: &str, selector: &str| {
            format!("assignments:\n  - name: {name}\n    match: '{selector}'\n    path: a.yaml\n")
        };
        assert!(error(&one("default", "true")).contains("reserved"));
        assert!(error(&one("-pilot", "true")).contains("must be 1 to 63"));
        assert!(error(&one(&"a".repeat(64), "true")).contains("must be 1 to 63"));
        assert!(error(&one("pilot", "device.")).contains("invalid match"));
        assert!(
            error(&format!(
                "{}{}",
                one("pilot", "true"),
                &one("pilot", "false")[12..]
            ))
            .contains("listed more than once")
        );
        assert!(error("assignments:\n  - name: a\n    match: 'true'\n").contains("path"));
        assert!(
            error("assignments:\n  - name: a\n    match: 'true'\n    path: a.yaml\n    when: x\n")
                .contains("unknown field")
        );
    }

    #[test]
    fn buckets_are_stable_and_spread() {
        assert_eq!(bucket("device-1"), bucket("device-1"));
        let mut counts = [0usize; 100];
        for index in 0..10_000 {
            let value = bucket(&format!("device-{index}"));
            assert!((0..100).contains(&value));
            counts[value as usize] += 1;
        }
        let below_ten: usize = counts[..10].iter().sum();
        assert!(
            (800..1200).contains(&below_ten),
            "about 10% of devices fall below 10, got {below_ten}"
        );
    }
}
