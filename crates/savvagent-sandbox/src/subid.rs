//! Slot users are subordinate ids of the runner's own user.
//!
//! Creating real accounts needs root. Every mainstream distribution instead gives each user a
//! range of subordinate uids and gids in `/etc/subuid` and `/etc/subgid`, which the setuid
//! `newuidmap`/`newgidmap` let that user map into a user namespace. A slot's uid is one id from
//! that range: to the kernel it is a different user from the runner, owning nothing the runner
//! owns, with no passwd entry.

use std::fs;
use std::path::Path;

use crate::error::{Error, Result};

/// The host uid and gid a slot's commands run as.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SlotIds {
    pub uid: u32,
    pub gid: u32,
}

/// One `start:count` range.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IdRange {
    pub start: u32,
    pub count: u32,
}

impl IdRange {
    pub fn contains(&self, id: u32) -> bool {
        id >= self.start && u64::from(id) < u64::from(self.start) + u64::from(self.count)
    }
}

/// The runner user's subordinate uid and gid ranges.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubordinateIds {
    pub uids: Vec<IdRange>,
    pub gids: Vec<IdRange>,
}

/// Parse `/etc/subuid`-format text, keeping the ranges for `user` (by name or by numeric uid).
pub(crate) fn parse_ranges(text: &str, user: &str, uid: u32) -> Vec<IdRange> {
    let uid_str = uid.to_string();
    text.lines()
        .filter_map(|line| {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                return None;
            }
            let mut parts = line.split(':');
            let owner = parts.next()?;
            let start = parts.next()?.trim().parse().ok()?;
            let count = parts.next()?.trim().parse().ok()?;
            ((owner == user || owner == uid_str) && count > 0).then_some(IdRange { start, count })
        })
        .collect()
}

/// The name `/etc/passwd` gives `uid`, if any.
fn user_name(passwd: &str, uid: u32) -> Option<String> {
    passwd.lines().find_map(|line| {
        let mut parts = line.split(':');
        let name = parts.next()?;
        let _password = parts.next()?;
        let id: u32 = parts.next()?.parse().ok()?;
        (id == uid).then(|| name.to_string())
    })
}

impl SubordinateIds {
    /// The current user's ranges from `/etc/subuid` and `/etc/subgid`.
    pub fn for_current_user() -> Result<Self> {
        let uid = rustix::process::getuid().as_raw();
        let passwd = fs::read_to_string("/etc/passwd").unwrap_or_default();
        let name = user_name(&passwd, uid).unwrap_or_default();
        let read = |p: &str| {
            fs::read_to_string(Path::new(p))
                .map_err(|e| Error::HostSetup(format!("cannot read {p}: {e}")))
        };
        let ids = SubordinateIds {
            uids: parse_ranges(&read("/etc/subuid")?, &name, uid),
            gids: parse_ranges(&read("/etc/subgid")?, &name, uid),
        };
        if ids.uids.is_empty() || ids.gids.is_empty() {
            return Err(Error::HostSetup(format!(
                "user {name:?} (uid {uid}) has no subordinate uid or gid range in /etc/subuid and /etc/subgid"
            )));
        }
        Ok(ids)
    }

    /// The ids for slot `index` (0-based): the `index`-th id of the first range of each kind.
    pub fn slot(&self, index: u32) -> Result<SlotIds> {
        let pick = |ranges: &[IdRange], kind: &str| {
            ranges
                .first()
                .filter(|r| index < r.count)
                .map(|r| r.start + index)
                .ok_or_else(|| {
                    Error::HostSetup(format!(
                        "slot {index} is outside the subordinate {kind} range"
                    ))
                })
        };
        Ok(SlotIds {
            uid: pick(&self.uids, "uid")?,
            gid: pick(&self.gids, "gid")?,
        })
    }

    pub fn contains(&self, ids: SlotIds) -> bool {
        self.uids.iter().any(|r| r.contains(ids.uid))
            && self.gids.iter().any(|r| r.contains(ids.gid))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ranges_by_name_or_uid() {
        let text = "# comment\nalice:100000:65536\nbob:165536:65536\n1000:300000:10\nbroken\n";
        assert_eq!(
            parse_ranges(text, "alice", 1000),
            vec![
                IdRange {
                    start: 100000,
                    count: 65536
                },
                IdRange {
                    start: 300000,
                    count: 10
                }
            ]
        );
        assert!(parse_ranges(text, "carol", 1002).is_empty());
    }

    #[test]
    fn slots_are_offsets_into_the_first_range() {
        let ids = SubordinateIds {
            uids: vec![IdRange {
                start: 100000,
                count: 4,
            }],
            gids: vec![IdRange {
                start: 200000,
                count: 4,
            }],
        };
        assert_eq!(
            ids.slot(3).expect("slot 3"),
            SlotIds {
                uid: 100003,
                gid: 200003
            }
        );
        assert!(ids.slot(4).is_err());
        assert!(ids.contains(SlotIds {
            uid: 100001,
            gid: 200002
        }));
        assert!(!ids.contains(SlotIds {
            uid: 1000,
            gid: 200002
        }));
    }

    #[test]
    fn finds_the_user_name_in_passwd() {
        let passwd = "root:x:0:0::/root:/bin/sh\nrunner:x:1001:1001::/home/runner:/bin/bash\n";
        assert_eq!(user_name(passwd, 1001).as_deref(), Some("runner"));
        assert_eq!(user_name(passwd, 5), None);
    }
}
