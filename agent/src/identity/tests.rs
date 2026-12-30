//! Tests of the identity file, in a folder of their own, so that no test needs root or changes this computer.

use std::os::unix::fs::MetadataExt;
use std::sync::atomic::{AtomicBool, Ordering};

use serde_json::{Value, json};
use uuid::Uuid;

use super::*;
use crate::pretend_server::{Authority, new_key};

/// The place for the folder of one test, which goes away with the test.
pub struct Place(PathBuf);

impl Place {
    pub fn new() -> Self {
        let place = std::env::temp_dir().join(format!("infra-agent-{}", Uuid::now_v7()));
        std::fs::create_dir(&place).unwrap();
        Self(place)
    }

    /// Not there yet, as on a new Machine.
    pub fn folder(&self) -> PathBuf {
        self.0.join("infra-agent")
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn identity() -> Identity {
    Identity {
        format_version: FORMAT_VERSION,
        address: "infra.example:8443".to_owned(),
        machine_id: "an ID".to_owned(),
        private_key: "a key".to_owned(),
        certificate: "one".to_owned(),
        certificate_authority: "two".to_owned(),
    }
}

fn mode(path: &Path) -> u32 {
    std::fs::metadata(path).unwrap().permissions().mode() & 0o777
}

fn files(folder: &Path) -> Vec<String> {
    let files = std::fs::read_dir(folder).unwrap();
    let names = files.map(|file| file.unwrap().file_name().into_string().unwrap());
    names.collect()
}

#[test]
fn the_file_has_the_address_and_only_root_reads_it() {
    let place = Place::new();
    let path = place.folder();
    // A folder that somebody made with more rights gets the right ones.
    std::fs::create_dir(&path).unwrap();
    std::fs::set_permissions(&path, Permissions::from_mode(0o755)).unwrap();
    let folder = Folder::open(&path).unwrap();
    let new_file = folder.new_file().unwrap();
    // Before the private key is in it. The room is there already, so a full disk stops the join before it begins.
    let reserved = std::fs::metadata(path.join(NEW_FILE)).unwrap();
    let size = reserved.len();
    assert!(size > 8 * 1024, "only {size} bytes");
    assert_eq!((mode(&path), mode(&path.join(NEW_FILE))), (0o700, 0o600));
    new_file.save(&identity()).unwrap();
    // The lock comes before the look for an identity, or a second command can replace this one.
    let second = Folder::open(&path);
    assert!(matches!(second.err(), Some(Error::OtherJoin(_))));
    drop(folder);

    assert_eq!(files(&path), [FILE]);
    assert_eq!(mode(&path.join(FILE)), 0o600);
    // The same file with another name. A copy can stop in the middle, and leaves a part of an identity.
    let saved = std::fs::metadata(path.join(FILE)).unwrap();
    assert_eq!(saved.ino(), reserved.ino(), "not one step");
    let text = std::fs::read_to_string(path.join(FILE)).unwrap();
    assert!(text.ends_with('}'), "a part of the room stays");
    let expected = json!({
        "format_version": 1,
        "address": "infra.example:8443",
        "machine_id": "an ID",
        "private_key": "a key",
        "certificate": "one",
        "certificate_authority": "two",
    });
    assert_eq!(serde_json::from_str::<Value>(&text).unwrap(), expected);

    let error = Folder::open(&path).err().unwrap().to_string();
    let file = path.join(FILE);
    // A revoked Agent that only starts again gets nowhere.
    let again = format!("delete {} and run this join again", file.display());
    for words in [START_COMMAND, STOP_COMMAND, &again] {
        assert!(error.contains(words), "{error}");
    }
}

#[test]
fn a_second_join_at_the_same_time_stops() {
    let place = Place::new();
    let first = Folder::open(&place.folder()).unwrap();
    let second = Folder::open(&place.folder());
    assert!(matches!(second.err(), Some(Error::OtherJoin(_))));
    // As while the first one waits for its answer. A second one would remove its new file, and the identity is lost.
    let new_file = first.new_file().unwrap();
    let second = Folder::open(&place.folder());
    assert!(matches!(second.err(), Some(Error::OtherJoin(_))));
    // Also when the first one failed, the next one can go on.
    drop(new_file);
    drop(first);
    assert!(Folder::open(&place.folder()).is_ok());
}

#[test]
fn the_file_of_a_killed_join_never_blocks_the_next_one() {
    let place = Place::new();
    let path = place.folder();
    std::fs::create_dir(&path).unwrap();
    std::fs::write(path.join(NEW_FILE), "an old and longer text ".repeat(100)).unwrap();
    std::fs::set_permissions(path.join(NEW_FILE), Permissions::from_mode(0o444)).unwrap();
    let folder = Folder::open(&path).unwrap();
    folder.new_file().unwrap().save(&identity()).unwrap();
    let text = std::fs::read_to_string(path.join(FILE)).unwrap();
    assert!(serde_json::from_str::<Value>(&text).is_ok(), "an old part");
}

#[test]
fn a_join_that_fails_leaves_no_file() {
    let place = Place::new();
    let path = place.folder();
    let folder = Folder::open(&path).unwrap();
    drop(folder.new_file().unwrap());
    assert_eq!(files(&path), [""; 0]);
}

#[test]
fn a_save_that_fails_is_named_and_leaves_no_new_file() {
    let place = Place::new();
    let path = place.folder();
    let folder = Folder::open(&path).unwrap();
    let new_file = folder.new_file().unwrap();
    // Nothing can replace a folder with a file.
    std::fs::create_dir(path.join(FILE)).unwrap();
    let error = new_file.save(&identity()).err().unwrap();
    assert!(matches!(error, Error::NotWritable(..)));
    assert!(
        error
            .to_string()
            .contains(path.join(FILE).to_str().unwrap())
    );
    assert_eq!(files(&path), [FILE]);
    assert!(path.join(FILE).is_dir());
}

#[test]
fn a_place_that_is_not_there_is_named() {
    let place = Place::new();
    let path = place.folder().join("deeper");
    let error = Folder::open(&path).err().unwrap();
    assert!(matches!(error, Error::NotWritable(..)));
    assert!(error.to_string().contains(path.to_str().unwrap()));
}

/// An identity whose parts fit together, saved in the folder.
fn saved(path: &Path) -> Identity {
    let address = Address::read("infra.example:8443").unwrap();
    let identity = Authority::new().identity(&new_key(), &address);
    let folder = Folder::open(path).unwrap();
    folder.new_file().unwrap().save(&identity).unwrap();
    identity
}

#[test]
fn only_a_whole_identity_of_this_format_is_read() {
    let place = Place::new();
    let path = place.folder();
    let identity = saved(&path);
    let (folder, read) = Folder::open_joined(&path).unwrap();
    assert!(read.private_key == identity.private_key, "another key");
    let second = Folder::open_joined(&path).err().unwrap();
    assert!(matches!(second, Error::OtherJoin(_)));
    assert!(second.to_string().contains(path.to_str().unwrap()));
    drop(folder);

    let good = serde_json::to_value(&identity).unwrap();
    let values: Vec<_> = good.as_object().unwrap().values().cloned().collect();
    let with = |field: &str, value: Value| {
        let mut changed = good.clone();
        changed[field] = value;
        changed.to_string()
    };
    for (name, text) in [
        ("nothing", String::new()),
        ("a list", json!(values).to_string()),
        ("another format", with("format_version", json!(2))),
        ("an unknown field", with("later", json!(1))),
        ("no address", with("address", json!("infra.example"))),
        ("no ID", with("machine_id", json!("../1"))),
        ("no authority", with("certificate_authority", json!("two"))),
        (
            "another key",
            with("private_key", json!(new_key().serialize_pem())),
        ),
    ] {
        std::fs::write(path.join(FILE), &text).unwrap();
        let error = Folder::open_joined(&path).err().unwrap();
        assert!(matches!(error, Error::NoIdentity(_)), "{name}");
        let has_key = format!("{error} {error:?}").contains("PRIVATE KEY");
        assert!(!has_key, "{name}: the message has the private key");
        let is_same = std::fs::read_to_string(path.join(FILE)).unwrap() == text;
        assert!(is_same, "{name}: the file changed");
    }
}

#[test]
fn a_replace_that_fails_keeps_the_old_identity() {
    let place = Place::new();
    let path = place.folder();
    let old = saved(&path);
    let (folder, _) = Folder::open_joined(&path).unwrap();
    let read = || std::fs::read(path.join(FILE)).unwrap();
    let before = read();
    let new = Identity {
        machine_id: Uuid::now_v7().to_string(),
        ..old
    };
    // Nobody can remove this as a file, also not root.
    std::fs::create_dir(path.join(NEW_FILE)).unwrap();
    let error = folder.replace(&new).err().unwrap();
    assert!(matches!(error, Error::NotWritable(..)));
    assert!(read() == before, "the file changed");
    std::fs::remove_dir(path.join(NEW_FILE)).unwrap();

    let number = || std::fs::metadata(path.join(FILE)).unwrap().ino();
    let old_file = number();
    folder.replace(&new).unwrap();
    // A write into the old file can stop in the middle, and leaves a part of an identity.
    assert_ne!(number(), old_file, "not one step");
    assert_eq!(files(&path), [FILE]);
    assert_eq!(mode(&path.join(FILE)), 0o600);
    drop(folder);
    let (_, read) = Folder::open_joined(&path).unwrap();
    assert_eq!(read.machine_id, new.machine_id);
}

/// A join that cannot sync its folder takes the file away. A renewal must not do that.
#[test]
fn a_replace_that_cannot_sync_its_folder_keeps_an_identity() {
    let place = Place::new();
    let path = place.folder();
    let identity = saved(&path);
    // Linux refuses to sync this file.
    let lock = File::open("/dev/null").unwrap();
    let folder = Folder { path, lock };
    let error = folder.replace(&identity).err().unwrap();
    assert!(matches!(error, Error::NotWritable(..)));
    let opened = Folder::open_joined(&place.folder());
    assert!(opened.is_ok(), "no identity any more");
}

/// Without the file, for example after a power failure in a gap, systemd does not start the Agent any more.
#[test]
fn a_replace_never_takes_the_file_away() {
    let place = Place::new();
    let path = place.folder();
    let identity = saved(&path);
    let (folder, _) = Folder::open_joined(&path).unwrap();
    let file = path.join(FILE);
    let [has_looked, is_over] = [(); 2].map(|()| AtomicBool::new(false));
    let (replaced, gone) = std::thread::scope(|scope| {
        let looks = scope.spawn(|| {
            let mut gone = 0;
            while !is_over.load(Ordering::Relaxed) {
                gone += usize::from(std::fs::symlink_metadata(&file).is_err());
                has_looked.store(true, Ordering::Relaxed);
            }
            gone
        });
        // On a busy computer, the thread can start late and then see nothing.
        while !has_looked.load(Ordering::Relaxed) {
            std::thread::yield_now();
        }
        let replaced = (0..100).try_for_each(|_| folder.replace(&identity));
        is_over.store(true, Ordering::Relaxed);
        (replaced, looks.join().unwrap())
    });
    replaced.unwrap();
    assert_eq!(gone, 0, "looks without a file");
}

/// For example, the identity is on a disk that is not there now. A join must not replace it.
#[test]
fn an_identity_that_is_a_link_to_nothing_stops_the_join() {
    let place = Place::new();
    let path = place.folder();
    std::fs::create_dir(&path).unwrap();
    std::os::unix::fs::symlink(path.join("nothing"), path.join(FILE)).unwrap();
    let opened = Folder::open(&path);
    assert!(matches!(opened, Err(Error::JoinedBefore(_))));
    assert!(std::fs::symlink_metadata(path.join(FILE)).is_ok());
}
