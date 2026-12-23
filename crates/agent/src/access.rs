//! Who may use the signed-in user's session through the local API.
//!
//! Devices have one user. On a host with several local accounts, the user's
//! session is the local account's that signed in (its owner): only it, or an
//! administrator, may sign in again, sign out, fetch gateway credentials, or
//! act for the user in other ways. While no one is signed in, anyone may.

use agentdesktop_core::model::EnrollmentStatus;

use crate::caller::Caller;

/// The refusal of a caller that is not the session's owner.
pub(crate) const SIGNED_IN_BY_ANOTHER_ACCOUNT: &str = "this device is signed in by another local account; only that account or an administrator can do this";

/// The local account that owns the signed-in user's session.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum LocalOwner {
    /// No user is signed in.
    NobodySignedIn,
    /// The session predates owners, or an administrator signed in: the first
    /// account to use it owns it.
    Unrecorded,
    /// The [`Caller::account`] that owns the session.
    Account(String),
}

#[derive(Debug, Eq, PartialEq)]
pub(crate) enum Decision {
    Allow,
    /// Allow, once the caller is recorded as the session's owner.
    Claim,
    Deny,
}

/// Whether `caller` may use a route that acts for the signed-in user.
pub(crate) fn decide(caller: &Caller, owner: &LocalOwner) -> Decision {
    match owner {
        LocalOwner::NobodySignedIn => Decision::Allow,
        _ if caller.admin => Decision::Allow,
        LocalOwner::Unrecorded => Decision::Claim,
        LocalOwner::Account(account) if *account == caller.account => Decision::Allow,
        LocalOwner::Account(_) => Decision::Deny,
    }
}

/// Whether `caller` may see where the pending user sign-in that `initiator`
/// started is completed: whoever completes it signs in for the initiator.
pub(crate) fn sees_sign_in_prompt(caller: &Caller, initiator: Option<&Caller>) -> bool {
    caller.admin || initiator.is_none_or(|initiator| initiator.account == caller.account)
}

/// `status` as `caller` sees it.
pub(crate) fn status_for(
    caller: &Caller,
    owner: &LocalOwner,
    initiator: Option<&Caller>,
    mut status: EnrollmentStatus,
) -> EnrollmentStatus {
    let sees_prompt = sees_sign_in_prompt(caller, initiator);
    if !sees_prompt {
        status.authorization_url = None;
        status.user_code = None;
    }
    status.another_local_account = !sees_prompt || decide(caller, owner) == Decision::Deny;
    status
}

#[cfg(test)]
mod tests {
    use agentdesktop_core::model::EnrollmentStatus;

    use super::{Decision, LocalOwner, decide, sees_sign_in_prompt, status_for};
    use crate::caller::Caller;

    fn caller(account: &str, admin: bool) -> Caller {
        Caller {
            account: account.to_owned(),
            admin,
        }
    }

    #[test]
    fn only_the_owner_or_an_administrator_acts_for_the_signed_in_user() {
        let owner = caller("1000", false);
        let other = caller("1001", false);
        let admin = caller("0", true);
        let owned = LocalOwner::Account("1000".to_owned());
        let cases = [
            (&owner, LocalOwner::NobodySignedIn, Decision::Allow),
            (&other, LocalOwner::NobodySignedIn, Decision::Allow),
            (&admin, LocalOwner::NobodySignedIn, Decision::Allow),
            (&owner, LocalOwner::Unrecorded, Decision::Claim),
            (&other, LocalOwner::Unrecorded, Decision::Claim),
            (&admin, LocalOwner::Unrecorded, Decision::Allow),
            (&owner, owned.clone(), Decision::Allow),
            (&other, owned.clone(), Decision::Deny),
            (&admin, owned.clone(), Decision::Allow),
            // An administrator's account owning the session gives a
            // non-elevated token of the same account no override.
            (
                &caller("S-1-5-21-1", false),
                LocalOwner::Account("S-1-5-21-1".to_owned()),
                Decision::Allow,
            ),
            (
                &caller("S-1-5-21-2", false),
                LocalOwner::Account("S-1-5-21-1".to_owned()),
                Decision::Deny,
            ),
        ];
        for (caller, owner, expected) in cases {
            assert_eq!(decide(caller, &owner), expected, "{caller:?} on {owner:?}");
        }
    }

    #[test]
    fn only_the_initiator_or_an_administrator_sees_a_pending_sign_in_prompt() {
        let initiator = caller("1000", false);
        assert!(sees_sign_in_prompt(&caller("1000", false), None));
        assert!(sees_sign_in_prompt(&caller("1001", false), None));
        assert!(sees_sign_in_prompt(&initiator, Some(&initiator)));
        assert!(!sees_sign_in_prompt(
            &caller("1001", false),
            Some(&initiator)
        ));
        assert!(sees_sign_in_prompt(&caller("0", true), Some(&initiator)));
        assert!(
            !sees_sign_in_prompt(&initiator, Some(&caller("0", true))),
            "an administrator's sign-in is not shown to other accounts"
        );
    }

    #[test]
    fn the_status_hides_another_accounts_prompt_and_tells_it_is_theirs() {
        let pending = EnrollmentStatus {
            status: EnrollmentStatus::ENROLLED.to_owned(),
            authorization_url: Some("https://idp.example/activate".to_owned()),
            user_code: Some("CODE".to_owned()),
            user: Some(EnrollmentStatus::USER_AWAITING_AUTHENTICATION.to_owned()),
            another_local_account: false,
        };
        let initiator = caller("1000", false);

        let own = status_for(
            &initiator,
            &LocalOwner::NobodySignedIn,
            Some(&initiator),
            pending.clone(),
        );
        assert_eq!(own, pending);

        let other = status_for(
            &caller("1001", false),
            &LocalOwner::NobodySignedIn,
            Some(&initiator),
            pending.clone(),
        );
        assert_eq!(other.authorization_url, None);
        assert_eq!(other.user_code, None);
        assert_eq!(other.user, pending.user);
        assert!(other.another_local_account);

        let signed_in = EnrollmentStatus {
            authorization_url: None,
            user_code: None,
            user: Some(EnrollmentStatus::USER_SIGNED_IN.to_owned()),
            ..pending
        };
        let owned = LocalOwner::Account("1000".to_owned());
        assert!(!status_for(&initiator, &owned, None, signed_in.clone()).another_local_account);
        assert!(
            status_for(&caller("1001", false), &owned, None, signed_in.clone())
                .another_local_account
        );
        assert!(
            !status_for(&caller("0", true), &owned, None, signed_in.clone()).another_local_account
        );
        assert!(
            !status_for(
                &caller("1001", false),
                &LocalOwner::Unrecorded,
                None,
                signed_in
            )
            .another_local_account,
            "an unclaimed session can still become the caller's"
        );
    }
}
