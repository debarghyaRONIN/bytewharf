//! The permission catalog: what each permission allows, and the built-in roles.
//!
//! Access is granted by role bindings: a role (a set of permissions) given to a user or a group
//! at a scope (the whole organization, a resource group of projects, one project or one
//! repository). What someone may do is the union of every binding that reaches them.

use serde::{Deserialize, Serialize};

use crate::store::Role;

macro_rules! perms {
    ($($variant:ident = $key:literal, $org:literal, $doc:literal;)*) => {
        /// One thing a role may allow.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        #[repr(u8)]
        pub enum Perm {
            $($variant,)*
        }

        impl Perm {
            pub const ALL: &'static [Perm] = &[$(Perm::$variant,)*];

            pub fn key(self) -> &'static str {
                match self {
                    $(Perm::$variant => $key,)*
                }
            }

            /// Whether this permission applies to the organization rather than to projects.
            pub fn is_org(self) -> bool {
                match self {
                    $(Perm::$variant => $org,)*
                }
            }

            pub fn description(self) -> &'static str {
                match self {
                    $(Perm::$variant => $doc,)*
                }
            }

            pub fn parse(s: &str) -> Option<Perm> {
                match s {
                    $($key => Some(Perm::$variant),)*
                    _ => None,
                }
            }
        }
    };
}

perms! {
    Read = "read", false, "See the project, its code, pull requests, runs and images";
    CodeWrite = "code.write", false, "Push commits and branches, and commit files from the editor";
    PullsWrite = "pulls.write", false, "Open, edit, review, close and reopen pull requests";
    PullsMerge = "pulls.merge", false, "Merge pull requests and add them to the merge queue";
    PipelinesRun = "pipelines.run", false, "Start, cancel and retry pipeline runs, and clear caches";
    PipelinesApprove = "pipelines.approve", false, "Approve pipeline jobs that wait for approval";
    PipelinesManage = "pipelines.manage", false, "Manage schedules and inbound triggers";
    RegistryPush = "registry.push", false, "Push images and delete tags";
    RegistryDelete = "registry.delete", false, "Delete whole images";
    ReposManage = "repos.manage", false, "Create and delete repositories, branch rules and mirrors; bypass protection where rules allow";
    SecretsManage = "secrets.manage", false, "Manage pipeline secrets";
    WebhooksManage = "webhooks.manage", false, "Manage webhooks";
    ProjectManage = "project.manage", false, "Change project settings and who has access";
    AuditRead = "audit.read", false, "Read the project's audit log";
    OrgProjectsCreate = "org.projects.create", true, "Create projects (when project creation is restricted)";
    OrgUsersManage = "org.users.manage", true, "Manage user accounts";
    OrgGroupsManage = "org.groups.manage", true, "Manage user groups and their members";
    OrgAccessManage = "org.access.manage", true, "Manage roles, resource groups and organization-wide access";
    OrgSettingsManage = "org.settings.manage", true, "Change organization settings and sign-in providers";
    OrgAuditRead = "org.audit.read", true, "Read and verify the organization's audit log";
    OrgRunnersManage = "org.runners.manage", true, "Register, pause and remove runners";
}

/// A set of permissions.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Perms(u64);

impl Perms {
    pub const NONE: Perms = Perms(0);

    pub fn all() -> Perms {
        Perms::of(Perm::ALL)
    }

    pub fn of(perms: &[Perm]) -> Perms {
        let mut p = Perms::NONE;
        for &x in perms {
            p.insert(x);
        }
        p
    }

    pub fn has(self, p: Perm) -> bool {
        self.0 & (1 << p as u8) != 0
    }

    pub fn insert(&mut self, p: Perm) {
        self.0 |= 1 << p as u8;
    }

    pub fn union(self, other: Perms) -> Perms {
        Perms(self.0 | other.0)
    }

    pub fn contains(self, other: Perms) -> bool {
        self.0 & other.0 == other.0
    }

    pub fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Only the project permissions.
    pub fn project_only(self) -> Perms {
        let mut p = Perms::NONE;
        for &x in Perm::ALL {
            if !x.is_org() && self.has(x) {
                p.insert(x);
            }
        }
        p
    }

    pub fn keys(self) -> Vec<&'static str> {
        Perm::ALL
            .iter()
            .filter(|p| self.has(**p))
            .map(|p| p.key())
            .collect()
    }

    /// Parses permission keys, rejecting unknown ones.
    pub fn parse(keys: &[String]) -> Result<Perms, String> {
        let mut p = Perms::NONE;
        for k in keys {
            p.insert(Perm::parse(k).ok_or_else(|| format!("unknown permission {k:?}"))?);
        }
        Ok(p)
    }

    /// The built-in role this set amounts to: the largest one it contains entirely.
    pub fn level(self) -> Role {
        if self.contains(builtin(Role::Admin)) {
            Role::Admin
        } else if self.contains(builtin(Role::Writer)) {
            Role::Writer
        } else if self.has(Perm::Read) {
            Role::Reader
        } else {
            Role::None
        }
    }
}

impl Serialize for Perms {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        self.keys().serialize(s)
    }
}

impl<'de> Deserialize<'de> for Perms {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let keys = Vec::<String>::deserialize(d)?;
        Perms::parse(&keys).map_err(serde::de::Error::custom)
    }
}

/// The permissions of a built-in role.
pub fn builtin(role: Role) -> Perms {
    use Perm::*;
    match role {
        Role::None => Perms::NONE,
        Role::Reader => Perms::of(&[Read]),
        Role::Writer => Perms::of(&[
            Read,
            CodeWrite,
            PullsWrite,
            PullsMerge,
            PipelinesRun,
            PipelinesApprove,
            RegistryPush,
        ]),
        Role::Admin => Perms::all().project_only(),
    }
}

/// What someone may do in one project (and, when worked out for one, one repository).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Access {
    pub perms: Perms,
    /// Sees the project only because of a repository binding: they may open the project and
    /// the repositories they hold roles on, nothing else of the project's.
    pub limited: bool,
}

impl Access {
    pub fn has(&self, p: Perm) -> bool {
        self.perms.has(p)
    }

    pub fn role(&self) -> Role {
        self.perms.level()
    }

    pub fn visible(&self) -> bool {
        self.perms.has(Perm::Read) || self.limited
    }
}

/// The kinds of scope a role binding can have.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Scope {
    Org,
    ResourceGroup,
    Project,
    Repo,
}

impl Scope {
    pub fn as_str(self) -> &'static str {
        match self {
            Scope::Org => "org",
            Scope::ResourceGroup => "resource_group",
            Scope::Project => "project",
            Scope::Repo => "repo",
        }
    }

    pub fn parse(s: &str) -> Option<Scope> {
        match s {
            "org" => Some(Scope::Org),
            "resource_group" => Some(Scope::ResourceGroup),
            "project" => Some(Scope::Project),
            "repo" => Some(Scope::Repo),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtins_nest_and_levels_round_trip() {
        assert!(builtin(Role::Writer).contains(builtin(Role::Reader)));
        assert!(builtin(Role::Admin).contains(builtin(Role::Writer)));
        for r in [Role::None, Role::Reader, Role::Writer, Role::Admin] {
            assert_eq!(builtin(r).level(), r);
        }
        assert!(!builtin(Role::Admin).has(Perm::OrgUsersManage));
        let mut p = builtin(Role::Reader);
        p.insert(Perm::PipelinesRun);
        assert_eq!(p.level(), Role::Reader);
    }

    #[test]
    fn keys_parse() {
        let p = Perms::parse(&["read".into(), "org.audit.read".into()]).unwrap();
        assert_eq!(p.keys(), vec!["read", "org.audit.read"]);
        assert!(Perms::parse(&["nope".into()]).is_err());
        assert_eq!(
            Perm::ALL.len(),
            Perm::ALL
                .iter()
                .map(|p| p.key())
                .collect::<std::collections::HashSet<_>>()
                .len()
        );
        assert!(Perm::ALL.len() < 64);
    }
}
