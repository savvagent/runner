//! The keyring's default collection, through the Secret Service on the session bus (RUN-62):
//! whether it exists and is unlocked ([`state`], [`diagnose`]), and creating or unlocking it with
//! a password read from the terminal ([`create_or_unlock`]), for a host with no desktop and so no
//! prompter.
//!
//! Creating and unlocking use gnome-keyring's `InternalUnsupportedGuiltRiddenInterface`
//! (`CreateWithMasterPassword`, `UnlockWithMasterPassword`), the interface its own tools use to
//! hand a password to the running daemon instead of asking a prompter. The password goes over the
//! session bus (a socket only this user can reach) in a `plain` Secret Service session; it is
//! never in argv, the environment, a file or a log. Nothing here starts a daemon: a bus that has
//! none for `org.freedesktop.secrets` may activate the one it is set up to, as `secret-tool`
//! would.

use std::time::Duration;

use crate::Secret;
use crate::dbus::{Connection, DbusError, Value};

/// The Secret Service's bus name.
pub const SERVICE: &str = "org.freedesktop.secrets";
const SERVICE_PATH: &str = "/org/freedesktop/secrets";
const SERVICE_IFACE: &str = "org.freedesktop.Secret.Service";
const COLLECTION_IFACE: &str = "org.freedesktop.Secret.Collection";
const SESSION_IFACE: &str = "org.freedesktop.Secret.Session";
const PROPERTIES_IFACE: &str = "org.freedesktop.DBus.Properties";
const GNOME_IFACE: &str = "org.gnome.keyring.InternalUnsupportedGuiltRiddenInterface";
/// Where gnome-keyring keeps the login collection.
pub const LOGIN_PATH: &str = "/org/freedesktop/secrets/collection/login";
/// The label a created collection gets (gnome-keyring names it `login` after it).
const LOGIN_LABEL: &str = "Login";

/// The command that creates or unlocks the keyring.
pub const KEYRING_COMMAND: &str = "savvagent-runner keyring";

/// How long one call may take. Unlocking derives a key from the password, which is quick.
const CALL_TIMEOUT: Duration = Duration::from_secs(30);
/// How long the diagnosis after a failed keyring access may take.
const DIAGNOSE_TIMEOUT: Duration = Duration::from_secs(5);

/// The Secret Service, one method call at a time.
pub trait SecretBus {
    /// Calls `interface.member` on `path` at [`SERVICE`].
    fn call(
        &mut self,
        path: &str,
        interface: &str,
        member: &str,
        args: &[Value],
    ) -> Result<Vec<Value>, DbusError>;
}

impl SecretBus for Connection {
    fn call(
        &mut self,
        path: &str,
        interface: &str,
        member: &str,
        args: &[Value],
    ) -> Result<Vec<Value>, DbusError> {
        Connection::call(self, Some(SERVICE), path, interface, member, args)
    }
}

/// The default collection's state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum State {
    /// No collection is the default, and there is no login collection to make it.
    NoDefault,
    /// No collection is the default, but the login collection exists.
    LoginNotDefault { locked: bool },
    /// The default collection at `path`.
    Default { path: String, locked: bool },
}

/// Why the keyring could not be created or unlocked. Never carries the password.
#[derive(Debug, thiserror::Error)]
pub enum KeyringError {
    #[error("cannot reach the Secret Service: {0}")]
    Bus(#[from] DbusError),
    #[error("the Secret Service answered something unexpected to {0}")]
    Unexpected(&'static str),
    #[error("{0}")]
    Password(String),
    #[error(
        "the Secret Service on the session bus is not gnome-keyring (it does not offer {GNOME_IFACE}); \
         create or unlock the keyring with that service's own tools"
    )]
    NotGnomeKeyring,
    #[error("the keyring was not unlocked: {0} (a wrong password?)")]
    Refused(String),
    #[error("the keyring was not created: {0}")]
    NotCreated(String),
    #[error("the keyring is still locked after the Secret Service accepted the password")]
    StillLocked,
}

/// What [`create_or_unlock`] did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Created the login collection and made it the default.
    Created,
    /// Unlocked the default collection.
    Unlocked,
    /// The default collection was already unlocked; no password was asked for.
    AlreadyUnlocked,
}

fn object_path(reply: &[Value], what: &'static str) -> Result<String, KeyringError> {
    match reply {
        [Value::Path(path), ..] => Ok(path.clone()),
        _ => Err(KeyringError::Unexpected(what)),
    }
}

fn property(
    bus: &mut dyn SecretBus,
    path: &str,
    interface: &str,
    name: &str,
) -> Result<Value, KeyringError> {
    let reply = bus.call(
        path,
        PROPERTIES_IFACE,
        "Get",
        &[Value::Str(interface.into()), Value::Str(name.into())],
    )?;
    match reply.into_iter().next() {
        Some(Value::Variant(inner)) => Ok(*inner),
        _ => Err(KeyringError::Unexpected("Properties.Get")),
    }
}

fn is_locked(bus: &mut dyn SecretBus, path: &str) -> Result<bool, KeyringError> {
    match property(bus, path, COLLECTION_IFACE, "Locked")? {
        Value::Bool(locked) => Ok(locked),
        _ => Err(KeyringError::Unexpected("the collection's Locked property")),
    }
}

/// The default collection's state.
pub fn state(bus: &mut dyn SecretBus) -> Result<State, KeyringError> {
    let alias = bus.call(
        SERVICE_PATH,
        SERVICE_IFACE,
        "ReadAlias",
        &[Value::Str("default".into())],
    )?;
    let path = object_path(&alias, "ReadAlias")?;
    if path != "/" {
        let locked = is_locked(bus, &path)?;
        return Ok(State::Default { path, locked });
    }
    let has_login = match property(bus, SERVICE_PATH, SERVICE_IFACE, "Collections")? {
        Value::Array { items, .. } => items
            .iter()
            .any(|item| *item == Value::Path(LOGIN_PATH.into())),
        _ => {
            return Err(KeyringError::Unexpected(
                "the service's Collections property",
            ));
        }
    };
    if has_login {
        Ok(State::LoginNotDefault {
            locked: is_locked(bus, LOGIN_PATH)?,
        })
    } else {
        Ok(State::NoDefault)
    }
}

/// Opens a `plain` session, whose secrets travel unencrypted over the (private) session bus.
fn open_session(bus: &mut dyn SecretBus) -> Result<String, KeyringError> {
    let reply = bus.call(
        SERVICE_PATH,
        SERVICE_IFACE,
        "OpenSession",
        &[
            Value::Str("plain".into()),
            Value::Variant(Box::new(Value::Str(String::new()))),
        ],
    )?;
    match reply.as_slice() {
        [_, Value::Path(session)] => Ok(session.clone()),
        _ => Err(KeyringError::Unexpected("OpenSession")),
    }
}

/// A Secret Service `secret` struct holding `password`. Wipe it after the call.
fn secret_struct(session: &str, password: &Secret) -> Value {
    Value::Struct(vec![
        Value::Path(session.into()),
        Value::Bytes(Vec::new()),
        Value::Bytes(password.expose().as_bytes().to_vec()),
        Value::Str("text/plain".into()),
    ])
}

/// Calls a gnome-keyring master-password method, wiping the password from the arguments after.
fn call_with_password(
    bus: &mut dyn SecretBus,
    member: &str,
    mut args: Vec<Value>,
) -> Result<Vec<Value>, DbusError> {
    let reply = bus.call(SERVICE_PATH, GNOME_IFACE, member, &args);
    args.iter_mut().for_each(Value::wipe);
    reply
}

fn not_gnome(err: &DbusError) -> bool {
    matches!(err, DbusError::Remote { name, .. }
        if name == "org.freedesktop.DBus.Error.UnknownMethod"
            || name == "org.freedesktop.DBus.Error.UnknownInterface")
}

/// The terminal's answer, without the line ending (spaces are part of a password).
fn line(answer: &Secret) -> &str {
    answer
        .expose()
        .strip_suffix('\n')
        .map_or(answer.expose(), |s| s.strip_suffix('\r').unwrap_or(s))
}

/// Asks for a new password twice; refuses an empty one or two that differ.
fn new_password(
    ask: &mut dyn FnMut(&str) -> Result<Secret, String>,
) -> Result<Secret, KeyringError> {
    let first = ask("New keyring password")?;
    let first = Secret::new(line(&first));
    if first.expose().is_empty() {
        return Err(KeyringError::Password(
            "an empty password would leave the keyring readable by anyone with the disk; \
             nothing was created"
                .into(),
        ));
    }
    let again = ask("The same password again")?;
    if line(&again) != first.expose() {
        return Err(KeyringError::Password(
            "the two passwords differ; nothing was created".into(),
        ));
    }
    Ok(first)
}

impl From<String> for KeyringError {
    fn from(why: String) -> Self {
        KeyringError::Password(why)
    }
}

/// Makes sure the default collection exists and is unlocked, asking `ask` (the terminal) for
/// the password: twice when the login collection is to be created, once to unlock it. The
/// result is checked: a collection still locked afterwards is an error, never a success.
pub fn create_or_unlock(
    bus: &mut dyn SecretBus,
    ask: &mut dyn FnMut(&str) -> Result<Secret, String>,
) -> Result<Outcome, KeyringError> {
    let (path, locked) = match state(bus)? {
        State::Default { path, locked } => (path, locked),
        State::LoginNotDefault { locked } => {
            set_default(bus, LOGIN_PATH)?;
            (LOGIN_PATH.to_owned(), locked)
        }
        State::NoDefault => {
            let password = new_password(ask)?;
            let session = open_session(bus)?;
            let label = Value::Array {
                elem: "{sv}".into(),
                items: vec![Value::Entry(
                    Box::new(Value::Str(format!("{COLLECTION_IFACE}.Label"))),
                    Box::new(Value::Variant(Box::new(Value::Str(LOGIN_LABEL.into())))),
                )],
            };
            let created = call_with_password(
                bus,
                "CreateWithMasterPassword",
                vec![label, secret_struct(&session, &password)],
            );
            close_session(bus, &session);
            let path = match created {
                Ok(reply) => object_path(&reply, "CreateWithMasterPassword")?,
                Err(err) if not_gnome(&err) => return Err(KeyringError::NotGnomeKeyring),
                Err(err) => return Err(KeyringError::NotCreated(err.to_string())),
            };
            set_default(bus, &path)?;
            if is_locked(bus, &path)? {
                return Err(KeyringError::StillLocked);
            }
            return Ok(Outcome::Created);
        }
    };
    if !locked {
        return Ok(Outcome::AlreadyUnlocked);
    }
    let answer = ask("Keyring password")?;
    let password = Secret::new(line(&answer));
    if password.expose().is_empty() {
        return Err(KeyringError::Password(
            "no password was entered; the keyring is still locked".into(),
        ));
    }
    let session = open_session(bus)?;
    let unlocked = call_with_password(
        bus,
        "UnlockWithMasterPassword",
        vec![
            Value::Path(path.clone()),
            secret_struct(&session, &password),
        ],
    );
    close_session(bus, &session);
    match unlocked {
        Ok(_) => {}
        Err(err) if not_gnome(&err) => return Err(KeyringError::NotGnomeKeyring),
        Err(err) => return Err(KeyringError::Refused(err.to_string())),
    }
    if is_locked(bus, &path)? {
        return Err(KeyringError::StillLocked);
    }
    Ok(Outcome::Unlocked)
}

fn set_default(bus: &mut dyn SecretBus, path: &str) -> Result<(), KeyringError> {
    bus.call(
        SERVICE_PATH,
        SERVICE_IFACE,
        "SetAlias",
        &[Value::Str("default".into()), Value::Path(path.into())],
    )?;
    Ok(())
}

/// Closes a session; a failure only leaves it to the daemon to close when the connection ends.
fn close_session(bus: &mut dyn SecretBus, session: &str) {
    let _ = bus.call(session, SESSION_IFACE, "Close", &[]);
}

/// [`create_or_unlock`] on the session bus's Secret Service.
pub fn create_or_unlock_session(
    ask: &mut dyn FnMut(&str) -> Result<Secret, String>,
) -> Result<Outcome, KeyringError> {
    let mut bus = Connection::session(CALL_TIMEOUT)?;
    create_or_unlock(&mut bus, ask)
}

/// Why the keyring cannot be used, when the cause is one [`KEYRING_COMMAND`] fixes: no default
/// collection, or a locked one (which, with no desktop, no prompter can unlock). `None` when the
/// keyring looks usable or its state cannot be told.
pub fn diagnosis(state: &State) -> Option<String> {
    let cause = match state {
        State::NoDefault => {
            "the keyring has no default collection (no login keyring was ever \
                             created on this host)"
        }
        State::LoginNotDefault { .. } => "the keyring has no default collection",
        State::Default { locked: true, .. } => {
            "the login keyring is locked, and with no \
                                                desktop session there is no prompter to unlock it"
        }
        State::Default { locked: false, .. } => return None,
    };
    Some(format!(
        "{cause}; run `{KEYRING_COMMAND}` in a terminal on this host to create or unlock it"
    ))
}

/// [`diagnosis`] of the session bus's keyring, asked within a few seconds.
pub fn diagnose() -> Option<String> {
    let mut bus = Connection::session(DIAGNOSE_TIMEOUT).ok()?;
    diagnosis(&state(&mut bus).ok()?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dbus::tests::fake_bus;
    use std::sync::{Arc, Mutex};

    /// gnome-keyring as the Secret Service: an optional collection with its password.
    #[derive(Default)]
    struct Keyring {
        /// The default collection's path, its password and whether it is locked.
        default: Option<(String, String, bool)>,
        /// Every method called, in order.
        calls: Vec<String>,
        /// Passwords seen in calls.
        passwords: Vec<String>,
        /// Not gnome-keyring: no master-password interface.
        foreign: bool,
    }

    impl Keyring {
        fn answer(
            &mut self,
            path: &str,
            member: &str,
            args: Vec<Value>,
        ) -> Result<Vec<Value>, (String, String)> {
            self.calls.push(member.to_owned());
            let password = |args: &[Value]| match args.last() {
                Some(Value::Struct(f)) => match f.get(2) {
                    Some(Value::Bytes(b)) => String::from_utf8(b.clone()).expect("utf-8"),
                    _ => panic!("no secret"),
                },
                _ => panic!("no secret"),
            };
            match member {
                "ReadAlias" => Ok(vec![Value::Path(
                    self.default.as_ref().map_or("/".into(), |d| d.0.clone()),
                )]),
                "Get" => match args.get(1) {
                    Some(Value::Str(name)) if name == "Locked" => {
                        let d = self.default.as_ref().expect("a collection");
                        assert_eq!(path, d.0);
                        Ok(vec![Value::Variant(Box::new(Value::Bool(d.2)))])
                    }
                    Some(Value::Str(name)) if name == "Collections" => {
                        Ok(vec![Value::Variant(Box::new(Value::Array {
                            elem: "o".into(),
                            items: vec![Value::Path(
                                "/org/freedesktop/secrets/collection/session".into(),
                            )],
                        }))])
                    }
                    other => panic!("unexpected property {other:?}"),
                },
                "OpenSession" => Ok(vec![
                    Value::Variant(Box::new(Value::Str(String::new()))),
                    Value::Path("/org/freedesktop/secrets/session/s7".into()),
                ]),
                "Close" | "SetAlias" => Ok(vec![]),
                _ if self.foreign => Err((
                    "org.freedesktop.DBus.Error.UnknownMethod".into(),
                    "no such method".into(),
                )),
                "CreateWithMasterPassword" => {
                    let pw = password(&args);
                    self.passwords.push(pw.clone());
                    self.default = Some((LOGIN_PATH.into(), pw, false));
                    Ok(vec![Value::Path(LOGIN_PATH.into())])
                }
                "UnlockWithMasterPassword" => {
                    let pw = password(&args);
                    self.passwords.push(pw.clone());
                    let d = self.default.as_mut().expect("a collection");
                    if d.1 == pw {
                        d.2 = false;
                        Ok(vec![])
                    } else {
                        Err((
                            "org.gnome.keyring.Error.Denied".into(),
                            "The password was invalid".into(),
                        ))
                    }
                }
                other => panic!("unexpected call {other}"),
            }
        }
    }

    /// A connection to a fake bus serving `keyring`.
    fn connect(keyring: &Arc<Mutex<Keyring>>) -> (Connection, crate::dbus::tests::FakeBus) {
        let served = Arc::clone(keyring);
        let bus = fake_bus(move |path, member, args| {
            served.lock().expect("lock").answer(path, member, args)
        });
        let connection = Connection::open(&bus.address, Duration::from_secs(5)).expect("connects");
        (connection, bus)
    }

    fn answers(lines: &[&str]) -> impl FnMut(&str) -> Result<Secret, String> {
        let mut lines: Vec<String> = lines.iter().rev().map(|s| format!("{s}\n")).collect();
        move |_| {
            lines
                .pop()
                .map(Secret::new)
                .ok_or_else(|| "asked too often".to_owned())
        }
    }

    #[test]
    fn no_default_collection_is_created_with_a_password_asked_twice() {
        let keyring = Arc::new(Mutex::new(Keyring::default()));
        let (mut bus, _fake) = connect(&keyring);
        let outcome = create_or_unlock(&mut bus, &mut answers(&["s3cret pass", "s3cret pass"]))
            .expect("created");
        assert_eq!(outcome, Outcome::Created);
        let k = keyring.lock().expect("lock");
        assert_eq!(k.passwords, ["s3cret pass"]);
        assert_eq!(k.default.as_ref().map(|d| d.2), Some(false));
        assert!(k.calls.contains(&"SetAlias".to_owned()), "{:?}", k.calls);
    }

    #[test]
    fn an_empty_or_mistyped_new_password_creates_nothing() {
        for typed in [&["", ""][..], &["one", "two"][..]] {
            let keyring = Arc::new(Mutex::new(Keyring::default()));
            let (mut bus, _fake) = connect(&keyring);
            let err = create_or_unlock(&mut bus, &mut answers(typed)).expect_err("refused");
            assert!(matches!(err, KeyringError::Password(_)), "{err}");
            let k = keyring.lock().expect("lock");
            assert!(k.default.is_none());
            assert!(!k.calls.contains(&"CreateWithMasterPassword".to_owned()));
        }
    }

    #[test]
    fn a_locked_collection_is_unlocked_with_the_right_password() {
        let keyring = Arc::new(Mutex::new(Keyring {
            default: Some((LOGIN_PATH.into(), "right".into(), true)),
            ..Keyring::default()
        }));
        let (mut bus, _fake) = connect(&keyring);
        let outcome = create_or_unlock(&mut bus, &mut answers(&["right"])).expect("unlocked");
        assert_eq!(outcome, Outcome::Unlocked);
        assert_eq!(
            keyring.lock().expect("lock").default.as_ref().map(|d| d.2),
            Some(false)
        );
        // Unlocked already: nothing is asked.
        let (mut bus, _fake) = connect(&keyring);
        let outcome = create_or_unlock(&mut bus, &mut answers(&[])).expect("ok");
        assert_eq!(outcome, Outcome::AlreadyUnlocked);
    }

    #[test]
    fn a_wrong_password_is_an_error_and_the_keyring_stays_locked() {
        let keyring = Arc::new(Mutex::new(Keyring {
            default: Some((LOGIN_PATH.into(), "right".into(), true)),
            ..Keyring::default()
        }));
        let (mut bus, _fake) = connect(&keyring);
        let err = create_or_unlock(&mut bus, &mut answers(&["wrong"])).expect_err("refused");
        let text = err.to_string();
        assert!(matches!(err, KeyringError::Refused(_)), "{text}");
        assert!(text.contains("wrong password"), "{text}");
        assert!(
            !text.contains("wrong\n") && !text.contains(": wrong"),
            "{text}"
        );
        assert_eq!(
            keyring.lock().expect("lock").default.as_ref().map(|d| d.2),
            Some(true)
        );
    }

    /// A service that says yes but leaves the collection locked is not taken at its word.
    #[test]
    fn an_unlock_that_leaves_the_keyring_locked_is_an_error() {
        let calls = Arc::new(Mutex::new(0));
        let seen = Arc::clone(&calls);
        let fake = fake_bus(move |_, member, _| {
            *seen.lock().expect("lock") += 1;
            match member {
                "ReadAlias" => Ok(vec![Value::Path(LOGIN_PATH.into())]),
                "Get" => Ok(vec![Value::Variant(Box::new(Value::Bool(true)))]),
                "OpenSession" => Ok(vec![
                    Value::Variant(Box::new(Value::Str(String::new()))),
                    Value::Path("/s".into()),
                ]),
                _ => Ok(vec![]),
            }
        });
        let mut bus = Connection::open(&fake.address, Duration::from_secs(5)).expect("connects");
        let err = create_or_unlock(&mut bus, &mut answers(&["pw"])).expect_err("still locked");
        assert!(matches!(err, KeyringError::StillLocked), "{err}");
    }

    #[test]
    fn another_secret_service_is_named_as_such() {
        let keyring = Arc::new(Mutex::new(Keyring {
            default: Some((LOGIN_PATH.into(), "right".into(), true)),
            foreign: true,
            ..Keyring::default()
        }));
        let (mut bus, _fake) = connect(&keyring);
        let err = create_or_unlock(&mut bus, &mut answers(&["right"])).expect_err("foreign");
        assert!(matches!(err, KeyringError::NotGnomeKeyring), "{err}");
    }

    #[test]
    fn the_diagnosis_names_the_cause_and_the_command() {
        let keyring = Arc::new(Mutex::new(Keyring::default()));
        let (mut bus, _fake) = connect(&keyring);
        let none = diagnosis(&state(&mut bus).expect("state")).expect("a cause");
        assert!(none.contains("no default collection"), "{none}");
        assert!(none.contains(KEYRING_COMMAND), "{none}");
        let locked = diagnosis(&State::Default {
            path: LOGIN_PATH.into(),
            locked: true,
        })
        .expect("a cause");
        assert!(
            locked.contains("locked") && locked.contains("prompter"),
            "{locked}"
        );
        assert!(locked.contains(KEYRING_COMMAND), "{locked}");
        assert_eq!(
            diagnosis(&State::Default {
                path: LOGIN_PATH.into(),
                locked: false
            }),
            None
        );
    }
}
