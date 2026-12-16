//! Branch protection: which rules apply to a branch, what a push may do, and what a pull request
//! needs before it can merge.
//!
//! Pushes are checked by a pre-receive hook (see [`PRE_RECEIVE_HOOK`]), the one place where Git
//! has the pushed objects, so a force push can be told from a fast-forward. The server works out
//! the rules for the pushing user and hands them to the hook through the environment.

use crate::store::{BranchRule, BranchRuleSettings};

/// Rules arrive in `BYTEWHARF_BRANCH_RULES`, one per line: `<pattern><TAB><flags>`, with flags
/// `p` (no pushes to an existing branch), `f` (no force pushes), `d` (no deletion) and `s` (new
/// commits need a verified signature; see `crate::gitrepo::signing`). A rule's
/// pattern is matched by `case`, where '*' matches any characters; patterns are validated to
/// contain no other glob or shell characters.
pub const PRE_RECEIVE_HOOK: &str = "#!/bin/sh
# Installed by Bytewharf: enforces branch protection on pushes.
[ -n \"$BYTEWHARF_BRANCH_RULES\" ] || exit 0
all_zero() { case \"$1\" in *[!0]*) return 1 ;; *) return 0 ;; esac; }
violation() {
  printf '%s\\n' \"$BYTEWHARF_BRANCH_RULES\" | while IFS='\t' read -r pattern flags; do
    [ -n \"$pattern\" ] || continue
    case \"$1\" in $pattern) ;; *) continue ;; esac
    if all_zero \"$3\"; then
      case \"$flags\" in *d*) echo \"branch $1 is protected: it cannot be deleted\"; exit 0 ;; esac
    elif ! all_zero \"$2\"; then
      case \"$flags\" in *p*) echo \"branch $1 is protected: changes must go through a pull request\"; exit 0 ;; esac
      case \"$flags\" in
        *f*) if ! git merge-base --is-ancestor \"$2\" \"$3\"; then
               echo \"branch $1 is protected: force pushes are not allowed\"; exit 0
             fi ;;
      esac
    fi
    if ! all_zero \"$3\"; then
      case \"$flags\" in
        *s*) bad=$(unsigned \"$3\")
             if [ -n \"$bad\" ]; then
               echo \"branch $1 is protected: commit $bad does not have a verified signature\"; exit 0
             fi ;;
      esac
    fi
  done
}
# Prints the first new commit reachable from $1 without a verified signature: a good SSH
# signature from a key registered to the committer's e-mail address, or a good OpenPGP signature
# from a key registered (in BYTEWHARF_GPG_EMAILS) for it.
unsigned() {
  git rev-list \"$1\" --not --all | while read -r c; do
    info=$(git log -1 --format='%G?%x09%GF%x09%GP%x09%GS%x09%ce' \"$c\")
    st=$(printf '%s' \"$info\" | cut -f1)
    key=$(printf '%s' \"$info\" | cut -f2)
    primary=$(printf '%s' \"$info\" | cut -f3)
    signer=$(printf '%s' \"$info\" | cut -f4 | tr 'A-Z' 'a-z')
    email=$(printf '%s' \"$info\" | cut -f5 | tr 'A-Z' 'a-z')
    ok=
    case \"$key\" in
      SHA256:*) [ \"$st\" = G ] && [ \"$signer\" = \"$email\" ] && ok=1 ;;
      ?*) [ -n \"$primary\" ] || primary=$key
          case \"$st\" in G|U)
            [ -n \"$BYTEWHARF_GPG_EMAILS\" ] && grep -qixF \"$primary $email\" \"$BYTEWHARF_GPG_EMAILS\" && ok=1 ;;
          esac ;;
    esac
    if [ -z \"$ok\" ]; then echo \"$c\"; break; fi
  done
}
status=0
while read -r old new ref; do
  case \"$ref\" in refs/heads/*) ;; *) continue ;; esac
  msg=$(violation \"${ref#refs/heads/}\" \"$old\" \"$new\")
  if [ -n \"$msg\" ]; then echo \"$msg\" >&2; status=1; fi
done
exit $status
";

/// Whether `pattern` is acceptable: branch-name characters, plus '*' as a wildcard.
pub fn valid_pattern(pattern: &str) -> bool {
    let probe = pattern.replace('*', "x");
    !pattern.is_empty()
        && pattern.len() <= 200
        && !pattern.chars().any(|c| c.is_control())
        && crate::server::valid_branch(&probe)
}

/// Checks the settings people submit.
pub fn validate(s: &BranchRuleSettings) -> Result<(), String> {
    if !valid_pattern(&s.pattern) {
        return Err("the pattern must be a branch name, optionally with '*' wildcards".into());
    }
    if s.required_approvals > 10 {
        return Err("at most 10 approvals can be required".into());
    }
    Ok(())
}

/// Matches like the hook's `case`: '*' matches any run of characters, including '/'.
pub fn matches(pattern: &str, branch: &str) -> bool {
    let parts: Vec<&str> = pattern.split('*').collect();
    if parts.len() == 1 {
        return pattern == branch;
    }
    let (first, last) = (parts[0], parts[parts.len() - 1]);
    if !branch.starts_with(first) || branch.len() < first.len() + last.len() {
        return false;
    }
    let mut rest = &branch[first.len()..];
    for part in &parts[1..parts.len() - 1] {
        match rest.find(part) {
            Some(i) => rest = &rest[i + part.len()..],
            None => return false,
        }
    }
    rest.ends_with(last)
}

/// The rules that apply to a branch, combined: each setting at its strictest.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Effective {
    pub patterns: Vec<String>,
    pub require_pull_request: bool,
    pub required_approvals: u32,
    pub dismiss_stale_approvals: bool,
    pub require_pipeline: bool,
    pub block_force_push: bool,
    pub block_deletion: bool,
    /// Every matching rule lets project admins bypass it.
    pub admins_bypass: bool,
    pub require_code_owner_review: bool,
    pub require_signed_commits: bool,
    pub require_merge_queue: bool,
}

pub fn effective(rules: &[BranchRule], branch: &str) -> Option<Effective> {
    let mut out: Option<Effective> = None;
    for r in rules.iter().map(|r| &r.settings) {
        if !matches(&r.pattern, branch) {
            continue;
        }
        let e = out.get_or_insert_with(|| Effective {
            admins_bypass: true,
            ..Default::default()
        });
        e.patterns.push(r.pattern.clone());
        e.require_pull_request |= r.require_pull_request;
        e.required_approvals = e.required_approvals.max(r.required_approvals);
        e.dismiss_stale_approvals |= r.dismiss_stale_approvals;
        e.require_pipeline |= r.require_pipeline;
        e.block_force_push |= r.block_force_push;
        e.block_deletion |= r.block_deletion;
        e.admins_bypass &= r.admins_bypass;
        e.require_code_owner_review |= r.require_code_owner_review;
        e.require_signed_commits |= r.require_signed_commits;
        e.require_merge_queue |= r.require_merge_queue;
    }
    out
}

/// The hook's rule lines for a push by someone with `role`. Rules a project admin may bypass are
/// left out for admins.
/// The rules a push must follow, as the pre-receive hook reads them. `can_bypass`: the pusher
/// may skip rules that let admins bypass them.
pub fn push_rules(rules: &[BranchRule], can_bypass: bool) -> String {
    rules
        .iter()
        .map(|r| &r.settings)
        .filter(|r| !(can_bypass && r.admins_bypass))
        .filter_map(|r| {
            let mut flags = String::new();
            if r.require_pull_request {
                flags.push('p');
            }
            if r.block_force_push {
                flags.push('f');
            }
            if r.block_deletion {
                flags.push('d');
            }
            if r.require_signed_commits {
                flags.push('s');
            }
            (!flags.is_empty()).then(|| format!("{}\t{flags}\n", r.pattern))
        })
        .collect()
}

/// A reviewer's latest verdict on a pull request.
pub struct Verdict<'a> {
    pub reviewer: &'a str,
    pub approved: bool,
    /// The commit the review was made on.
    pub commit: Option<&'a str>,
}

/// What a pull request still needs before it may merge under `rules`.
pub fn merge_blockers(
    rules: &Effective,
    verdicts: &[Verdict],
    head: &str,
    pipeline_passed: Option<bool>,
) -> (u32, Vec<String>) {
    let mut blockers = Vec::new();
    let approvals = verdicts
        .iter()
        .filter(|v| v.approved && (!rules.dismiss_stale_approvals || v.commit == Some(head)))
        .count() as u32;
    if rules.required_approvals > 0 {
        if approvals < rules.required_approvals {
            blockers.push(format!(
                "needs {} approving review{}{} (has {approvals})",
                rules.required_approvals,
                if rules.required_approvals == 1 {
                    ""
                } else {
                    "s"
                },
                if rules.dismiss_stale_approvals {
                    " of the latest commit"
                } else {
                    ""
                }
            ));
        }
        let mut requested: Vec<&str> = verdicts
            .iter()
            .filter(|v| !v.approved)
            .map(|v| v.reviewer)
            .collect();
        requested.sort();
        if !requested.is_empty() {
            blockers.push(format!("changes requested by {}", requested.join(", ")));
        }
    }
    if rules.require_pipeline {
        match pipeline_passed {
            Some(true) => {}
            Some(false) => blockers.push("the pipeline has not passed on the latest commit".into()),
            None => blockers.push("no pipeline has run on the latest commit".into()),
        }
    }
    (approvals, blockers)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(pattern: &str, f: impl FnOnce(&mut BranchRuleSettings)) -> BranchRule {
        let mut settings = BranchRuleSettings {
            pattern: pattern.into(),
            require_pull_request: false,
            required_approvals: 0,
            dismiss_stale_approvals: false,
            require_pipeline: false,
            block_force_push: false,
            block_deletion: false,
            admins_bypass: false,
            require_code_owner_review: false,
            require_signed_commits: false,
            require_merge_queue: false,
        };
        f(&mut settings);
        BranchRule {
            id: 0,
            settings,
            created_at: 0,
            updated_at: 0,
        }
    }

    #[test]
    fn patterns() {
        for (p, b, want) in [
            ("main", "main", true),
            ("main", "main2", false),
            ("release/*", "release/1.0", true),
            ("release/*", "release/1/hotfix", true),
            ("release/*", "release", false),
            ("*", "anything/at/all", true),
            ("*-stable", "v2-stable", true),
            ("*-stable", "v2-stable-x", false),
            ("a*b*c", "abc", true),
            ("a*b*c", "axxbyyc", true),
            ("a*b*c", "acb", false),
            ("ab*ba", "aba", false),
        ] {
            assert_eq!(matches(p, b), want, "{p} vs {b}");
        }
        for ok in ["main", "release/*", "*", "feat-*-x"] {
            assert!(valid_pattern(ok), "{ok}");
        }
        for bad in ["", "a b", "a?", "a[b]", "x\ty", "a..b", "-x", "a\\b"] {
            assert!(!valid_pattern(bad), "{bad:?}");
        }
    }

    #[test]
    fn strictest_setting_wins() {
        let rules = vec![
            rule("*", |r| {
                r.block_deletion = true;
                r.required_approvals = 1;
                r.admins_bypass = true;
            }),
            rule("main", |r| {
                r.require_pull_request = true;
                r.required_approvals = 2;
            }),
        ];
        let e = effective(&rules, "main").unwrap();
        assert_eq!(e.patterns, vec!["*", "main"]);
        assert!(e.require_pull_request && e.block_deletion && !e.block_force_push);
        assert_eq!(e.required_approvals, 2);
        assert!(!e.admins_bypass);
        let e = effective(&rules, "dev").unwrap();
        assert!(e.admins_bypass && !e.require_pull_request);
        assert!(effective(&rules[1..], "dev").is_none());
    }

    #[test]
    fn push_rules_for_roles() {
        let rules = vec![
            rule("main", |r| {
                r.require_pull_request = true;
                r.block_force_push = true;
                r.admins_bypass = true;
            }),
            rule("release/*", |r| r.block_deletion = true),
            rule("docs", |r| r.required_approvals = 1),
        ];
        assert_eq!(push_rules(&rules, false), "main\tpf\nrelease/*\td\n");
        assert_eq!(push_rules(&rules, true), "release/*\td\n");
    }

    #[test]
    fn blockers() {
        let rules = Effective {
            required_approvals: 2,
            dismiss_stale_approvals: true,
            require_pipeline: true,
            ..Default::default()
        };
        let v = |reviewer, approved, commit| Verdict {
            reviewer,
            approved,
            commit: Some(commit),
        };
        let (n, b) = merge_blockers(
            &rules,
            &[v("bob", true, "new"), v("carol", true, "old")],
            "new",
            Some(true),
        );
        assert_eq!(n, 1);
        assert_eq!(
            b,
            vec!["needs 2 approving reviews of the latest commit (has 1)"]
        );

        let (n, b) = merge_blockers(
            &rules,
            &[
                v("bob", true, "new"),
                v("carol", true, "new"),
                v("dave", false, "old"),
            ],
            "new",
            None,
        );
        assert_eq!(n, 2);
        assert_eq!(
            b,
            vec![
                "changes requested by dave",
                "no pipeline has run on the latest commit"
            ]
        );

        let (_, b) = merge_blockers(
            &rules,
            &[v("bob", true, "new"), v("carol", true, "new")],
            "new",
            Some(true),
        );
        assert!(b.is_empty());
        let lax = Effective::default();
        assert!(
            merge_blockers(&lax, &[v("dave", false, "x")], "new", Some(false))
                .1
                .is_empty()
        );
    }
}
