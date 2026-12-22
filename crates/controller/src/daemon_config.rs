use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    sync::{Arc, RwLock},
    time::Duration,
};

use agentdesktop_core::config::ControllerDaemonConfig;
use agentdesktop_proto::fleet::DaemonConfig;
use anyhow::Context;
use notify::{Event, EventKind, RecursiveMode};
use sha2::{Digest, Sha256};
use tokio::sync::{mpsc, watch};
use tracing::{error, info, warn};

use crate::assignments::{self, DEFAULT_NAME, DeviceFacts, Selector};

/// The daemon configurations the controller serves under one revision: the
/// default one, and the named ones assigned to devices by selectors.
pub struct DaemonConfigSet {
    default: DaemonConfig,
    assignments: Vec<Assignment>,
    /// Identifies the whole set, so an unchanged reload is not published.
    fingerprint: Vec<u8>,
}

/// A named configuration and the devices it is assigned to.
pub struct Assignment {
    pub name: String,
    pub selector: Selector,
    pub config: DaemonConfig,
}

impl DaemonConfigSet {
    /// One configuration for every device.
    pub fn single(default: DaemonConfig) -> Self {
        Self::new(default, Vec::new())
    }

    /// `assignments` must carry the revision of `default`.
    pub fn new(default: DaemonConfig, assignments: Vec<Assignment>) -> Self {
        let mut hasher = Sha256::new();
        let mut part = |bytes: &[u8]| {
            hasher.update((bytes.len() as u64).to_be_bytes());
            hasher.update(bytes);
        };
        part(&default.sha256);
        for assignment in &assignments {
            part(assignment.name.as_bytes());
            part(assignment.selector.source().as_bytes());
            part(&assignment.config.sha256);
        }
        let fingerprint = hasher.finalize().to_vec();
        Self {
            default,
            assignments,
            fingerprint,
        }
    }

    pub fn revision(&self) -> u64 {
        self.default.revision
    }

    pub fn default_config(&self) -> &DaemonConfig {
        &self.default
    }

    pub fn assignments(&self) -> &[Assignment] {
        &self.assignments
    }

    /// Whether a device's assignment can depend on the user signed in on it.
    pub fn reads_user(&self) -> bool {
        self.assignments
            .iter()
            .any(|assignment| assignment.selector.reads_user())
    }

    /// The configuration sent under `name`: the default's, or an
    /// assignment's. The default when no assignment has that name any more.
    pub fn named(&self, name: Option<&str>) -> &DaemonConfig {
        name.and_then(|name| {
            self.assignments
                .iter()
                .find(|assignment| assignment.name == name)
        })
        .map_or(&self.default, |assignment| &assignment.config)
    }

    /// The name and configuration of the first assignment that matches the
    /// device, else the default configuration.
    pub fn assign(&self, facts: &DeviceFacts) -> (&str, &DaemonConfig) {
        self.assignments
            .iter()
            .find(|assignment| assignment.selector.matches(facts))
            .map_or((DEFAULT_NAME, &self.default), |assignment| {
                (assignment.name.as_str(), &assignment.config)
            })
    }
}

/// Live, last-known-good daemon configuration shared by controller surfaces.
#[derive(Clone)]
pub struct DaemonConfigStore {
    sender: watch::Sender<Option<Arc<DaemonConfigSet>>>,
    reload_error: Arc<RwLock<Option<String>>>,
}

impl DaemonConfigStore {
    pub fn new(initial: Option<DaemonConfig>) -> Self {
        Self::with_set(initial.map(DaemonConfigSet::single))
    }

    pub fn with_set(initial: Option<DaemonConfigSet>) -> Self {
        let (sender, _) = watch::channel(initial.map(Arc::new));
        Self {
            sender,
            reload_error: Arc::new(RwLock::new(None)),
        }
    }

    /// The default configuration: the one for devices no assignment matches.
    pub fn current(&self) -> Option<DaemonConfig> {
        self.sender.borrow().as_ref().map(|set| set.default.clone())
    }

    pub fn current_set(&self) -> Option<Arc<DaemonConfigSet>> {
        self.sender.borrow().clone()
    }

    pub fn subscribe(&self) -> watch::Receiver<Option<Arc<DaemonConfigSet>>> {
        self.sender.subscribe()
    }

    pub fn reload_error(&self) -> Option<String> {
        self.reload_error
            .read()
            .expect("daemon-config reload status lock poisoned")
            .clone()
    }

    pub(crate) fn publish(&self, next: DaemonConfig) -> bool {
        self.publish_set(DaemonConfigSet::single(next))
    }

    pub(crate) fn publish_set(&self, next: DaemonConfigSet) -> bool {
        self.clear_error();
        self.sender.send_if_modified(|current| {
            if current.as_ref().is_some_and(|current| {
                current.revision() > next.revision()
                    || (current.revision() == next.revision()
                        && current.fingerprint == next.fingerprint)
            }) {
                return false;
            }
            *current = Some(Arc::new(next));
            true
        })
    }

    /// Records a failed load; returns whether the message differs from the
    /// previously recorded one, so repeated failures can be logged once.
    pub(crate) fn record_error(&self, error: &anyhow::Error) -> bool {
        let message = format!("{error:#}");
        let mut current = self
            .reload_error
            .write()
            .expect("daemon-config reload status lock poisoned");
        let changed = current.as_deref() != Some(message.as_str());
        *current = Some(message);
        changed
    }

    pub(crate) fn clear_error(&self) {
        *self
            .reload_error
            .write()
            .expect("daemon-config reload status lock poisoned") = None;
    }
}

pub(crate) fn from_database(revision: i64, yaml: String) -> anyhow::Result<DaemonConfig> {
    let revision =
        u64::try_from(revision).context("daemon configuration revision is out of range")?;
    let yaml = yaml.into_bytes();
    let text = std::str::from_utf8(&yaml).context("stored daemon configuration is not UTF-8")?;
    agentdesktop_core::config::parse_daemon(text)
        .context("validate stored daemon configuration")?;
    let sha256 = Sha256::digest(&yaml).to_vec();
    Ok(DaemonConfig {
        revision,
        yaml,
        sha256,
    })
}

/// The files a file-mode controller serves daemon configurations from.
#[derive(Clone, Debug)]
pub struct FileSource {
    /// The default configuration.
    pub path: PathBuf,
    pub revision: u64,
    /// The assignments file, if any. Configuration paths in it are resolved
    /// from its directory.
    pub assignments_path: Option<PathBuf>,
}

impl FileSource {
    pub fn new(config: &ControllerDaemonConfig) -> Option<Self> {
        Some(Self {
            path: config.path.clone()?,
            revision: config.file_revision(),
            assignments_path: config.assignments_path.clone(),
        })
    }
}

/// Loads and validates the default configuration, the assignments file and
/// every configuration it names. All of them, or none, are served.
pub fn load_set(source: &FileSource) -> anyhow::Result<DaemonConfigSet> {
    load_set_from(source, &mut Vec::new())
}

/// [`load_set`], adding to `files` each file it reads, also when one of them
/// fails, so the watcher can follow the files it may have to read again.
fn load_set_from(source: &FileSource, files: &mut Vec<PathBuf>) -> anyhow::Result<DaemonConfigSet> {
    files.push(source.path.clone());
    let default = load(&source.path, source.revision)?;
    let Some(assignments_path) = &source.assignments_path else {
        return Ok(DaemonConfigSet::single(default));
    };
    files.push(assignments_path.clone());
    let contents = std::fs::read_to_string(assignments_path).with_context(|| {
        format!(
            "read daemon configuration assignments from {}",
            assignments_path.display()
        )
    })?;
    let specs = assignments::parse(&contents).with_context(|| {
        format!(
            "load daemon configuration assignments from {}",
            assignments_path.display()
        )
    })?;
    let directory = assignments_path.parent().unwrap_or_else(|| Path::new("."));
    let mut loaded = Vec::with_capacity(specs.len());
    for spec in specs {
        let path = directory.join(&spec.path);
        files.push(path.clone());
        let config = load(&path, source.revision)
            .with_context(|| format!("load the configuration of assignment {:?}", spec.name))?;
        loaded.push(Assignment {
            name: spec.name,
            selector: spec.selector,
            config,
        });
    }
    Ok(DaemonConfigSet::new(default, loaded))
}

/// How often the watcher checks that it still watches the directories it
/// should, and retries a failed load. Events cover the common changes; this
/// covers what produces no event in a watched directory, such as a directory
/// created later or one replaced by another.
const RESYNC_INTERVAL: Duration = Duration::from_secs(15);

/// Watches the files of a [`FileSource`] and publishes validated changes.
///
/// The parent directory of each file is always watched so atomic replacement
/// continues to work after an inode watch is invalidated. Each debounced batch
/// also re-resolves symlinks, covering Kubernetes projected-volume rotations.
/// A change to any of the files reloads all of them.
pub fn watch(source: FileSource, store: DaemonConfigStore) -> anyhow::Result<()> {
    let (event_sender, mut events) = mpsc::unbounded_channel();
    let mut watcher =
        notify_debouncer_full::new_debouncer(Duration::from_millis(250), None, move |result| {
            let _ = event_sender.send(result);
        })
        .context("create daemon configuration watcher")?;
    let mut watched = WatchedFiles::default();
    // The files may have changed since they were loaded at startup, so load
    // them again once they are watched.
    let (loaded, watching) = load_watched(&source, &mut watched, &mut watcher);
    watching?;
    reloaded(&source, &store, loaded, false);
    info!(path = %source.path.display(), assignments = ?source.assignments_path, "watching daemon configuration");
    tokio::spawn(async move {
        let mut resync = tokio::time::interval(RESYNC_INTERVAL);
        resync.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        resync.reset();
        loop {
            let retry = tokio::select! {
                result = events.recv() => {
                    let Some(result) = result else { break };
                    let batch = match result {
                        Ok(batch) => batch,
                        Err(errors) => {
                            warn!(?errors, "daemon configuration watch error");
                            continue;
                        }
                    };
                    if !watched.changed_by(&batch) {
                        continue;
                    }
                    false
                }
                _ = resync.tick() => {
                    if !watched.stale() && store.reload_error().is_none() {
                        continue;
                    }
                    true
                }
            };
            let (loaded, watching) = load_watched(&source, &mut watched, &mut watcher);
            if let Err(error) = watching {
                warn!(error = %format!("{error:#}"), "could not watch a daemon configuration directory");
            }
            reloaded(&source, &store, loaded, retry);
        }
    });
    Ok(())
}

/// Loads the files and watches their directories. A file changed in a
/// directory before it was watched produced no event, so the files are
/// loaded again while that adds directories. Returns the load, and whether
/// every directory is watched.
fn load_watched(
    source: &FileSource,
    watched: &mut WatchedFiles,
    watcher: &mut impl DirectoryWatcher,
) -> (anyhow::Result<DaemonConfigSet>, anyhow::Result<()>) {
    const ATTEMPTS: usize = 4;
    let mut attempt = 0;
    loop {
        attempt += 1;
        let mut files = Vec::new();
        let loaded = load_set_from(source, &mut files);
        match watched.update(watcher, &files) {
            Ok(true) if attempt < ATTEMPTS => continue,
            Ok(_) => return (loaded, Ok(())),
            Err(error) => return (loaded, Err(error)),
        }
    }
}

/// Publishes a load, or records its failure. A retry logs only a failure
/// that differs from the last one.
fn reloaded(
    source: &FileSource,
    store: &DaemonConfigStore,
    loaded: anyhow::Result<DaemonConfigSet>,
    retry: bool,
) {
    match loaded {
        Ok(set) => {
            let assignments = set.assignments().len();
            if store.publish_set(set) {
                info!(path = %source.path.display(), revision = source.revision, assignments, "reloaded daemon configuration");
            }
        }
        Err(error) => {
            if store.record_error(&error) || !retry {
                error!(
                    path = %source.path.display(),
                    error = %format!("{error:#}"),
                    "failed to reload daemon configuration; retaining last good configuration"
                );
            }
        }
    }
}

/// Watches and unwatches directories; the debouncer, or a fake in tests.
trait DirectoryWatcher {
    fn watch(&mut self, directory: &Path) -> anyhow::Result<()>;
    fn unwatch(&mut self, directory: &Path);
}

impl<T: notify::Watcher, C: notify_debouncer_full::FileIdCache> DirectoryWatcher
    for notify_debouncer_full::Debouncer<T, C>
{
    fn watch(&mut self, directory: &Path) -> anyhow::Result<()> {
        notify_debouncer_full::Debouncer::watch(self, directory, RecursiveMode::NonRecursive)
            .with_context(|| {
                format!(
                    "watch daemon configuration directory {}",
                    directory.display()
                )
            })
    }

    fn unwatch(&mut self, directory: &Path) {
        // A directory that was removed may no longer be watched.
        let _ = notify_debouncer_full::Debouncer::unwatch(self, directory);
    }
}

/// Which directory a path names: replacing a directory with another under
/// the same name changes it.
type DirectoryIdentity = (u64, u64);

#[cfg(unix)]
fn directory_identity(directory: &Path) -> Option<DirectoryIdentity> {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(directory)
        .ok()
        .map(|metadata| (metadata.dev(), metadata.ino()))
}

#[cfg(not(unix))]
fn directory_identity(directory: &Path) -> Option<DirectoryIdentity> {
    std::fs::metadata(directory).ok().map(|_| (0, 0))
}

/// The files a watcher follows, with the target each resolved to, and the
/// directories it watches.
#[derive(Default)]
struct WatchedFiles {
    /// The files as the configuration names them.
    requested: Vec<PathBuf>,
    files: Vec<(PathBuf, Option<PathBuf>)>,
    directories: HashMap<PathBuf, Option<DirectoryIdentity>>,
}

impl WatchedFiles {
    /// Follows `files` from now on. Watches each file's directory or, while
    /// that does not exist, its nearest existing ancestor, so creating the
    /// directory is seen. A directory replaced since it was watched is
    /// watched again, and one no longer needed is unwatched. Fails on the
    /// first directory that cannot be watched, after trying the others;
    /// otherwise returns whether it started watching a directory.
    fn update(
        &mut self,
        watcher: &mut impl DirectoryWatcher,
        files: &[PathBuf],
    ) -> anyhow::Result<bool> {
        let wanted = watched_directories(files)?;
        self.directories.retain(|directory, identity| {
            let keep = wanted.get(directory) == Some(identity);
            if !keep {
                watcher.unwatch(directory);
            }
            keep
        });
        let mut first_error = None;
        let mut added = false;
        for (directory, identity) in wanted {
            if self.directories.contains_key(&directory) {
                continue;
            }
            match watcher.watch(&directory) {
                Ok(()) => {
                    self.directories.insert(directory, identity);
                    added = true;
                }
                Err(error) => {
                    first_error.get_or_insert(error);
                }
            }
        }
        let mut followed: Vec<(PathBuf, Option<PathBuf>)> = Vec::with_capacity(files.len());
        for file in files {
            let Ok(path) = normalize_watch_path(file) else {
                continue;
            };
            if followed.iter().any(|(known, _)| known == &path) {
                continue;
            }
            let target = resolve_target(&path);
            followed.push((path, target));
        }
        self.requested = files.to_vec();
        self.files = followed;
        first_error.map_or(Ok(added), Err)
    }

    /// Whether the directories to watch are no longer the ones watched: one
    /// was created, replaced or removed, or could not be watched.
    fn stale(&self) -> bool {
        watched_directories(&self.requested).map_or(true, |wanted| wanted != self.directories)
    }

    /// Whether `batch` may have changed one of the files, and resolves each
    /// file's target again.
    fn changed_by(&mut self, batch: &[notify_debouncer_full::DebouncedEvent]) -> bool {
        let mut changed = batch.iter().any(|event| {
            self.directories
                .keys()
                .any(|directory| directory_structure_changed(&event.event, directory))
        });
        for (path, target) in &mut self.files {
            let next_target = resolve_target(path);
            changed = changed
                || *target != next_target
                || batch.iter().any(|event| {
                    event_triggers_reload(
                        &event.event,
                        path,
                        target.as_deref(),
                        next_target.as_deref(),
                    )
                });
            *target = next_target;
        }
        changed || self.stale()
    }
}

/// The directory to watch for each of `files`, with its identity: the
/// file's directory, or its nearest existing ancestor. The default
/// configuration's directory, the first file, has to exist.
fn watched_directories(
    files: &[PathBuf],
) -> anyhow::Result<HashMap<PathBuf, Option<DirectoryIdentity>>> {
    let mut directories = HashMap::new();
    for (index, file) in files.iter().enumerate() {
        let directory = match normalize_watch_path(file) {
            Ok(path) => path
                .parent()
                .context("daemon configuration path has no parent")?
                .to_path_buf(),
            Err(error) if index == 0 => return Err(error),
            Err(_) => match nearest_existing_ancestor(file) {
                Some(ancestor) => ancestor,
                None => continue,
            },
        };
        let identity = directory_identity(&directory);
        directories.insert(directory, identity);
    }
    Ok(directories)
}

fn nearest_existing_ancestor(file: &Path) -> Option<PathBuf> {
    let absolute = if file.is_absolute() {
        file.to_path_buf()
    } else {
        std::env::current_dir().ok()?.join(file)
    };
    absolute
        .ancestors()
        .skip(1)
        .find_map(|ancestor| std::fs::canonicalize(ancestor).ok())
}

pub fn load(path: &Path, revision: u64) -> anyhow::Result<DaemonConfig> {
    let yaml = std::fs::read(path)
        .with_context(|| format!("read daemon configuration from {}", path.display()))?;
    let text = std::str::from_utf8(&yaml).context("daemon configuration is not UTF-8")?;
    agentdesktop_core::config::parse_daemon(text).context("validate daemon configuration")?;
    let sha256 = Sha256::digest(&yaml).to_vec();
    Ok(DaemonConfig {
        revision,
        yaml,
        sha256,
    })
}

fn directory_structure_changed(event: &Event, parent: &Path) -> bool {
    matches!(
        event.kind,
        EventKind::Create(_)
            | EventKind::Remove(_)
            | EventKind::Modify(notify::event::ModifyKind::Name(_))
    ) && event.paths.iter().any(|path| path.parent() == Some(parent))
}

fn normalize_watch_path(path: &Path) -> anyhow::Result<PathBuf> {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .context("resolve current directory")?
            .join(path)
    };
    let parent = absolute
        .parent()
        .context("daemon configuration path has no parent")?;
    let file_name = absolute
        .file_name()
        .context("daemon configuration path has no file name")?;
    let parent = std::fs::canonicalize(parent).with_context(|| {
        format!(
            "resolve daemon configuration directory {}",
            parent.display()
        )
    })?;
    Ok(parent.join(file_name))
}

fn resolve_target(path: &Path) -> Option<PathBuf> {
    std::fs::canonicalize(path).ok()
}

fn event_triggers_reload(
    event: &Event,
    path: &Path,
    previous_target: Option<&Path>,
    current_target: Option<&Path>,
) -> bool {
    if !matches!(
        event.kind,
        EventKind::Modify(_)
            | EventKind::Create(_)
            | EventKind::Remove(_)
            | EventKind::Access(notify::event::AccessKind::Close(
                notify::event::AccessMode::Write
            ))
    ) {
        return false;
    }
    event.paths.iter().any(|event_path| {
        event_path == path
            || previous_target.is_some_and(|target| event_path == target)
            || current_target.is_some_and(|target| event_path == target)
    })
}

#[cfg(test)]
mod tests {
    use tokio::time::{Instant, sleep, timeout};

    use super::*;

    #[test]
    fn publishes_only_newer_revisions_or_changed_content_at_the_same_revision() {
        let config = |revision, hash| DaemonConfig {
            revision,
            yaml: vec![hash],
            sha256: vec![hash],
        };
        let store = DaemonConfigStore::new(Some(config(2, 1)));
        let mut updates = store.subscribe();
        assert!(!store.publish(config(1, 2)));
        assert!(!store.publish(config(2, 1)));
        assert!(!updates.has_changed().unwrap());
        assert!(store.publish(config(2, 2)));
        assert!(updates.has_changed().unwrap());
        updates.borrow_and_update();
        assert!(store.publish(config(3, 3)));
        assert!(!store.publish(config(2, 4)));
        assert_eq!(store.current().unwrap().revision, 3);
    }

    #[test]
    fn concurrent_publications_never_leave_an_older_revision() {
        for _ in 0..100 {
            let store = DaemonConfigStore::new(None);
            std::thread::scope(|scope| {
                for revision in 1..=8 {
                    let store = store.clone();
                    scope.spawn(move || {
                        store.publish(DaemonConfig {
                            revision,
                            yaml: vec![],
                            sha256: vec![],
                        });
                    });
                }
            });
            assert_eq!(store.current().unwrap().revision, 8);
        }
    }

    fn temporary_directory(name: &str) -> PathBuf {
        let directory = std::env::temp_dir().join(format!(
            "agentdesktop-{name}-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(directory.join("groups")).expect("create test directory");
        // Watch events name canonical paths (/private/var on macOS).
        std::fs::canonicalize(directory).expect("canonical test directory")
    }

    fn write(path: &Path, contents: &str) {
        let staged = path.with_extension("tmp");
        std::fs::write(&staged, contents).expect("write staged file");
        std::fs::rename(&staged, path).expect("replace file");
    }

    fn names(set: &DaemonConfigSet) -> Vec<&str> {
        set.assignments()
            .iter()
            .map(|assignment| assignment.name.as_str())
            .collect()
    }

    const ASSIGNMENTS: &str = r#"
assignments:
  - name: pilot
    match: device.labels.?ring.orValue("") == "pilot"
    path: groups/pilot.yaml
  - name: next
    match: device.bucket < 10
    path: /ABSOLUTE/next.yaml
"#;

    #[test]
    fn loads_the_default_the_assignments_and_their_configurations() {
        let directory = temporary_directory("config-set");
        let default = directory.join("daemon.yaml");
        let assignments = directory.join("assignments.yaml");
        write(&default, "programs: {}\n");
        write(
            &directory.join("groups/pilot.yaml"),
            "programs:\n  claudeCode: {}\n",
        );
        write(&directory.join("next.yaml"), "programs:\n  codex: {}\n");
        let contents = ASSIGNMENTS.replace("/ABSOLUTE", &directory.display().to_string());
        write(&assignments, &contents);
        let source = FileSource {
            path: default.clone(),
            revision: 4,
            assignments_path: Some(assignments.clone()),
        };

        let set = load_set(&source).expect("load the set");
        assert_eq!(set.revision(), 4);
        assert_eq!(names(&set), ["pilot", "next"]);
        assert!(set.assignments().iter().all(|a| a.config.revision == 4));
        assert_eq!(
            set.assignments()[0].config.yaml,
            b"programs:\n  claudeCode: {}\n"
        );
        assert!(!set.reads_user());

        // Without an assignments file, one configuration for every device.
        let single = load_set(&FileSource {
            assignments_path: None,
            ..source.clone()
        })
        .expect("load the default alone");
        assert!(single.assignments().is_empty());

        // Every configuration is validated; any failure fails the whole set.
        let error = |source: &FileSource| format!("{:#}", load_set(source).err().expect("fails"));
        write(&directory.join("groups/pilot.yaml"), "programs: [");
        assert!(error(&source).contains(r#"assignment "pilot""#));
        write(&directory.join("groups/pilot.yaml"), "programs: {}\n");
        std::fs::remove_file(directory.join("next.yaml")).unwrap();
        assert!(error(&source).contains(r#"assignment "next""#));
        write(
            &assignments,
            "assignments:\n  - name: default\n    match: 'true'\n    path: daemon.yaml\n",
        );
        assert!(error(&source).contains("reserved"));
        std::fs::remove_file(&assignments).unwrap();
        assert!(error(&source).contains("read daemon configuration assignments"));

        let _ = std::fs::remove_dir_all(directory);
    }

    #[tokio::test]
    async fn watches_the_assignments_and_their_configurations() {
        let directory = temporary_directory("config-set-watch");
        let default = directory.join("daemon.yaml");
        let assignments = directory.join("assignments.yaml");
        let pilot = directory.join("groups/pilot.yaml");
        write(&default, "programs: {}\n");
        write(&pilot, "programs:\n  claudeCode: {}\n");
        write(
            &assignments,
            "assignments:\n  - name: pilot\n    match: 'device.bucket < 10'\n    path: groups/pilot.yaml\n",
        );
        let source = FileSource {
            path: default.clone(),
            revision: 2,
            assignments_path: Some(assignments.clone()),
        };
        let store = DaemonConfigStore::with_set(Some(load_set(&source).expect("initial set")));
        watch(source, store.clone()).expect("start watcher");
        sleep(Duration::from_millis(50)).await;
        let pilot_sha = |store: &DaemonConfigStore| {
            store.current_set().unwrap().assignments()[0]
                .config
                .sha256
                .clone()
        };
        let initial = pilot_sha(&store);

        // A change to an assigned configuration, in a subdirectory.
        let mut updates = store.subscribe();
        write(&pilot, "programs:\n  codex: {}\n");
        timeout(Duration::from_secs(3), updates.changed())
            .await
            .expect("reload after the assigned configuration changed")
            .unwrap();
        assert_ne!(pilot_sha(&store), initial);

        // A broken assignments file keeps the last good set.
        write(
            &assignments,
            "assignments:\n  - name: pilot\n    match: 'device.'\n    path: groups/pilot.yaml\n",
        );
        let deadline = Instant::now() + Duration::from_secs(3);
        while store.reload_error().is_none() && Instant::now() < deadline {
            sleep(Duration::from_millis(25)).await;
        }
        assert!(store.reload_error().unwrap().contains("invalid match"));
        assert_eq!(names(&store.current_set().unwrap()), ["pilot"]);

        // A new assignment whose configuration is in a directory not yet watched.
        std::fs::create_dir(directory.join("teams")).unwrap();
        write(&directory.join("teams/sales.yaml"), "programs: {}\n");
        updates.borrow_and_update();
        write(
            &assignments,
            "assignments:\n  - name: sales\n    match: '\"sales\" in user.claims.?groups.orValue([])'\n    path: teams/sales.yaml\n  - name: pilot\n    match: 'device.bucket < 10'\n    path: groups/pilot.yaml\n",
        );
        timeout(Duration::from_secs(3), updates.changed())
            .await
            .expect("reload after the assignments changed")
            .unwrap();
        let set = store.current_set().unwrap();
        assert_eq!(names(&set), ["sales", "pilot"]);
        assert!(set.reads_user());
        assert!(store.reload_error().is_none());

        // ...and that directory is watched from now on.
        updates.borrow_and_update();
        write(
            &directory.join("teams/sales.yaml"),
            "programs:\n  codex: {}\n",
        );
        timeout(Duration::from_secs(3), updates.changed())
            .await
            .expect("reload after a configuration in the new directory changed")
            .unwrap();

        let _ = std::fs::remove_dir_all(directory);
    }

    #[tokio::test]
    async fn watches_for_a_directory_created_after_an_assignment_named_it() {
        let directory = temporary_directory("config-set-new-directory");
        let default = directory.join("controller/daemon.yaml");
        let assignments = directory.join("controller/assignments.yaml");
        std::fs::create_dir(directory.join("controller")).unwrap();
        write(&default, "programs: {}\n");
        write(&assignments, "assignments: []\n");
        let source = FileSource {
            path: default,
            revision: 2,
            assignments_path: Some(assignments.clone()),
        };
        let store = DaemonConfigStore::with_set(Some(load_set(&source).expect("initial set")));
        watch(source, store.clone()).expect("start watcher");
        sleep(Duration::from_millis(50)).await;

        // The assignment names a configuration in a directory that does not
        // exist yet: the last good set is kept.
        write(
            &assignments,
            "assignments:\n  - name: pilot\n    match: 'device.bucket < 10'\n    path: ../new-team/pilot.yaml\n",
        );
        let deadline = Instant::now() + Duration::from_secs(3);
        while store.reload_error().is_none() && Instant::now() < deadline {
            sleep(Duration::from_millis(25)).await;
        }
        assert!(store.reload_error().is_some());
        assert!(names(&store.current_set().unwrap()).is_empty());

        // Creating it, and nothing else, is seen.
        let mut updates = store.subscribe();
        updates.borrow_and_update();
        std::fs::create_dir(directory.join("new-team")).unwrap();
        write(&directory.join("new-team/pilot.yaml"), "programs: {}\n");
        timeout(Duration::from_secs(3), updates.changed())
            .await
            .expect("reload after the directory was created")
            .unwrap();
        assert_eq!(names(&store.current_set().unwrap()), ["pilot"]);
        assert!(store.reload_error().is_none());

        let _ = std::fs::remove_dir_all(directory);
    }

    #[derive(Default)]
    struct RecordingWatcher {
        watched: Vec<PathBuf>,
        unwatched: Vec<PathBuf>,
    }

    impl DirectoryWatcher for RecordingWatcher {
        fn watch(&mut self, directory: &Path) -> anyhow::Result<()> {
            self.watched.push(directory.to_path_buf());
            Ok(())
        }

        fn unwatch(&mut self, directory: &Path) {
            self.unwatched.push(directory.to_path_buf());
        }
    }

    #[test]
    fn watches_again_a_directory_replaced_or_created_since_it_was_watched() {
        let directory = temporary_directory("config-set-watched-directories");
        let default = directory.join("daemon.yaml");
        let pilot = directory.join("groups/pilot.yaml");
        let later = directory.join("later/sales.yaml");
        write(&default, "programs: {}\n");
        write(&pilot, "programs: {}\n");
        let root = std::fs::canonicalize(&directory).unwrap();
        let groups = root.join("groups");
        let files = [default, pilot.clone(), later.clone()];
        let mut watcher = RecordingWatcher::default();
        let mut watched = WatchedFiles::default();

        // A missing directory is watched through its nearest ancestor.
        assert!(watched.update(&mut watcher, &files).unwrap());
        watcher.watched.sort();
        assert_eq!(watcher.watched, [root.clone(), groups.clone()]);
        assert!(!watched.stale());
        assert!(!watched.update(&mut watcher, &files).unwrap());

        // A directory replaced by another under the same name.
        std::fs::rename(&groups, root.join("groups.old")).unwrap();
        std::fs::create_dir(&groups).unwrap();
        write(&pilot, "programs:\n  codex: {}\n");
        assert!(watched.stale());
        watcher.watched.clear();
        assert!(watched.update(&mut watcher, &files).unwrap());
        assert_eq!(watcher.unwatched, std::slice::from_ref(&groups));
        assert_eq!(watcher.watched, [groups]);
        assert!(!watched.stale());

        // A directory created after it was named.
        std::fs::create_dir(root.join("later")).unwrap();
        write(&later, "programs: {}\n");
        assert!(watched.stale());
        watcher.watched.clear();
        assert!(watched.update(&mut watcher, &files).unwrap());
        assert_eq!(watcher.watched, [root.join("later")]);
        assert!(!watched.stale());

        let _ = std::fs::remove_dir_all(directory);
    }

    #[tokio::test]
    async fn watches_atomic_replacements_and_retains_last_good_config() {
        let directory = std::env::temp_dir().join(format!(
            "agentdesktop-config-watch-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&directory).expect("create test directory");
        let path = directory.join("daemon.yaml");
        std::fs::write(&path, "programs:\n  claudeCode: {}\n").expect("write initial config");
        let initial = load(&path, 7).expect("load initial config");
        let initial_hash = initial.sha256.clone();
        let store = DaemonConfigStore::new(Some(initial));
        let source = FileSource {
            path: path.clone(),
            revision: 7,
            assignments_path: None,
        };
        watch(source, store.clone()).expect("start watcher");
        sleep(Duration::from_millis(50)).await;

        let invalid = directory.join("invalid.tmp");
        std::fs::write(&invalid, "programs: [").expect("write invalid replacement");
        std::fs::rename(&invalid, &path).expect("replace with invalid config");
        let deadline = Instant::now() + Duration::from_secs(3);
        while store.reload_error().is_none() && Instant::now() < deadline {
            sleep(Duration::from_millis(25)).await;
        }
        assert!(store.reload_error().is_some());
        assert_eq!(
            store.current().expect("last good config").sha256,
            initial_hash
        );

        let mut updates = store.subscribe();
        let valid = directory.join("valid.tmp");
        std::fs::write(
            &valid,
            "programs:\n  claudeCode:\n    permissions:\n      defaultMode: plan\n",
        )
        .expect("write valid replacement");
        std::fs::rename(&valid, &path).expect("replace with valid config");
        timeout(Duration::from_secs(3), updates.changed())
            .await
            .expect("watch update timeout")
            .expect("watch channel remains open");
        assert_ne!(
            store.current().expect("updated config").sha256,
            initial_hash
        );
        assert!(store.reload_error().is_none());

        let _ = std::fs::remove_file(path);
        let _ = std::fs::remove_dir(directory);
    }
}
