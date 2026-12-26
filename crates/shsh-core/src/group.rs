//! The chain of signed changes that every member of a group keeps.
//!
//! No server decides who may do what, so each client checks every change by itself. When
//! two people change the group at once the chain splits, and [`Chain::receive`] makes
//! everyone choose the same branch.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use shsh_proto::{
    IdentityKeys, Signature,
    group::{
        Action, Change, GroupId, GroupName, GroupState, Hash, MAX_MEMBERS, Member, Permissions,
        Role, SignedChange,
    },
    names::{ServerName, Username},
    signing,
};
use vodozemac::{Ed25519PublicKey, Ed25519Signature, olm::Account};

use crate::{Error, Result, profile::Profile, vault::random};

/// How many changes can still be replaced by another branch.
const MAX_CHANGES: usize = 100;

/// A state of the group, and the hash that the next change has to point to.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Snapshot {
    pub state: GroupState,
    pub revision: u64,
    pub hash: Hash,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Chain {
    group: GroupId,
    /// Where `changes` start. Nothing before it can be replaced.
    base: Snapshot,
    changes: Vec<SignedChange>,
    current: Snapshot,
}

/// What came out of the changes that someone sent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// They were already part of the chain.
    Known,
    /// They follow what was known.
    Extended,
    /// They won over these ones, whose authors may want to propose them again.
    Replaced(Vec<SignedChange>),
    /// They lost against the ones that were known.
    Lost,
    /// They follow a change that is not known. The sender has to give the earlier ones.
    Missing,
    /// The owner signed two different branches, so the group may be split. The one that
    /// was known stays.
    Contradiction,
}

impl Chain {
    /// Starts a group with only its owner.
    pub fn create(
        group: GroupId,
        name: GroupName,
        owner: &Username,
        keys: &IdentityKeys,
    ) -> Result<Self> {
        let state = GroupState {
            name,
            members: vec![Member {
                username: owner.clone(),
                keys: *keys,
                role: Role::Owner,
            }],
            permissions: Permissions::default(),
            expiry: None,
            temporary: false,
            dissolved: false,
        };
        let base = Snapshot {
            hash: hash_state(&group, &state)?,
            state,
            revision: 0,
        };
        Ok(Self {
            group,
            current: base.clone(),
            base,
            changes: Vec::new(),
        })
    }

    pub fn group(&self) -> &GroupId {
        &self.group
    }

    pub fn state(&self) -> &GroupState {
        &self.current.state
    }

    pub fn revision(&self) -> u64 {
        self.current.revision
    }

    /// Identifies the last change.
    pub fn hash(&self) -> &Hash {
        &self.current.hash
    }

    /// The changes after the one that `hash` identifies, or all of them if it is unknown.
    pub fn changes_after(&self, hash: &Hash) -> &[SignedChange] {
        let known = self
            .changes
            .iter()
            .position(|signed| signed.change.previous == *hash);
        if *hash == self.current.hash {
            &[]
        } else {
            &self.changes[known.unwrap_or(0)..]
        }
    }

    /// Adds a change of this account and returns it, to send it to the others.
    pub(crate) fn propose(
        &mut self,
        account: &Account,
        server: &ServerName,
        author: &Username,
        action: Action,
    ) -> Result<SignedChange> {
        let state = apply(&self.current.state, author, &action)?;
        let change = Change {
            group: self.group,
            revision: self.current.revision + 1,
            previous: self.current.hash,
            author: author.clone(),
            action,
            state: hash_state(&self.group, &state)?,
        };
        let bytes = change_bytes(server, &change)?;
        self.current = Snapshot {
            state,
            revision: change.revision,
            hash: Sha256::digest(&bytes).into(),
        };
        let signed = SignedChange {
            change,
            signature: Signature(account.sign(bytes).to_bytes()),
        };
        self.changes.push(signed.clone());
        self.forget_old(server)?;
        Ok(signed)
    }

    /// Checks some consecutive changes and decides whether they become part of the chain.
    ///
    /// After an error nothing has changed. The result does not depend on the order in which
    /// the branches arrive:
    ///
    /// 1. The branch with the change of the highest role wins.
    /// 2. Between equals, the one whose first change has the lowest hash.
    ///
    /// Only the owner can remove an admin, and only someone of a higher role can remove a
    /// member. That is why nobody can undo their own removal with an old branch.
    pub fn receive(&mut self, server: &ServerName, received: &[SignedChange]) -> Result<Outcome> {
        let Some(first) = received.first() else {
            return Ok(Outcome::Known);
        };
        // Everything up to here is common to both branches.
        let mut point = self.base.clone();
        let mut kept = 0;
        while point.hash != first.change.previous {
            let Some(known) = self.changes.get(kept) else {
                return Ok(Outcome::Missing);
            };
            point = replay(server, &self.group, &point, known)?.0;
            kept += 1;
        }
        let mut new = received;
        while let (Some(known), Some(next)) = (self.changes.get(kept), new.first())
            && known.change == next.change
        {
            // Its signature is not checked, because the one that is kept was.
            point = replay(server, &self.group, &point, known)?.0;
            kept += 1;
            new = &new[1..];
        }
        if new.is_empty() {
            return Ok(Outcome::Known);
        }

        let theirs = Branch::new(server, &self.group, &point, new, follow)?;
        let outcome = if kept == self.changes.len() {
            Outcome::Extended
        } else {
            let mine = Branch::new(server, &self.group, &point, &self.changes[kept..], replay)?;
            if mine.rank == Role::Owner && theirs.rank == Role::Owner {
                return Ok(Outcome::Contradiction);
            }
            // A lower hash goes first, so the comparison is the other way around.
            if (mine.rank, theirs.first) > (theirs.rank, mine.first) {
                return Ok(Outcome::Lost);
            }
            Outcome::Replaced(self.changes.split_off(kept))
        };
        self.changes.extend_from_slice(new);
        self.current = theirs.end;
        self.forget_old(server)?;
        Ok(outcome)
    }

    fn forget_old(&mut self, server: &ServerName) -> Result<()> {
        let extra = self.changes.len().saturating_sub(MAX_CHANGES);
        for old in self.changes.drain(..extra) {
            self.base = replay(server, &self.group, &self.base, &old)?.0;
        }
        Ok(())
    }
}

/// [`follow`] for what arrives, and [`replay`] for what was already checked.
type Step = fn(&ServerName, &GroupId, &Snapshot, &SignedChange) -> Result<(Snapshot, Role)>;

/// What decides between two branches, once every change in them proved to be valid.
struct Branch {
    /// The highest role that an author had when making a change.
    rank: Role,
    first: Hash,
    end: Snapshot,
}

impl Branch {
    fn new(
        server: &ServerName,
        group: &GroupId,
        start: &Snapshot,
        changes: &[SignedChange],
        step: Step,
    ) -> Result<Self> {
        let mut end = start.clone();
        let mut rank = Role::Member;
        let mut first = None;
        for signed in changes {
            let (next, role) = step(server, group, &end, signed)?;
            rank = rank.max(role);
            first.get_or_insert(next.hash);
            end = next;
        }
        Ok(Self {
            rank,
            first: first.unwrap_or(start.hash),
            end,
        })
    }
}

/// Checks one change against the state before it, and its signature. Returns the state
/// after it, and the role that the author had.
fn follow(
    server: &ServerName,
    group: &GroupId,
    from: &Snapshot,
    signed: &SignedChange,
) -> Result<(Snapshot, Role)> {
    let author = find(&from.state, &signed.change.author).ok_or(Error::NotAllowedInGroup)?;
    let bytes = change_bytes(server, &signed.change)?;
    let key = Ed25519PublicKey::from_slice(&author.keys.ed25519).map_err(|_| Error::InvalidKey)?;
    let signature =
        Ed25519Signature::from_slice(&signed.signature.0).map_err(|_| Error::InvalidKey)?;
    key.verify(&bytes, &signature)
        .map_err(|_| Error::InvalidKey)?;
    replay(server, group, from, signed)
}

/// The same as [`follow`], for a change whose signature was checked before.
fn replay(
    server: &ServerName,
    group: &GroupId,
    from: &Snapshot,
    signed: &SignedChange,
) -> Result<(Snapshot, Role)> {
    let change = &signed.change;
    let follows = change.group == *group
        && change.previous == from.hash
        && Some(change.revision) == from.revision.checked_add(1);
    if !follows {
        return Err(Error::InvalidGroupChange);
    }
    let role = find(&from.state, &change.author)
        .ok_or(Error::NotAllowedInGroup)?
        .role;
    let state = apply(&from.state, &change.author, &change.action)?;
    if hash_state(group, &state)? != change.state {
        return Err(Error::InvalidGroupChange);
    }
    let next = Snapshot {
        state,
        revision: change.revision,
        hash: Sha256::digest(change_bytes(server, change)?).into(),
    };
    Ok((next, role))
}

fn find<'a>(state: &'a GroupState, username: &Username) -> Option<&'a Member> {
    state.members.iter().find(|m| m.username == *username)
}

/// Returns the state after `action`, if `author` is allowed to do it.
fn apply(state: &GroupState, author: &Username, action: &Action) -> Result<GroupState> {
    let role = find(state, author).ok_or(Error::NotAllowedInGroup)?.role;
    if state.dissolved || !may(state, author, role, action) {
        return Err(Error::NotAllowedInGroup);
    }

    let mut next = state.clone();
    match action {
        Action::Rename(name) => next.name = name.clone(),
        Action::SetPermissions(permissions) => next.permissions = *permissions,
        Action::SetRole { username, role } => {
            for member in &mut next.members {
                if member.username == *username {
                    member.role = *role;
                } else if *role == Role::Owner && member.role == Role::Owner {
                    member.role = Role::Admin;
                }
            }
        }
        Action::Add { username, keys } => {
            if find(state, username).is_some() {
                return Err(Error::InvalidGroupChange);
            }
            if state.members.len() >= MAX_MEMBERS {
                return Err(Error::GroupFull);
            }
            next.members.push(Member {
                username: username.clone(),
                keys: *keys,
                role: Role::Member,
            });
        }
        Action::Remove(username) => next.members.retain(|m| m.username != *username),
        Action::SetExpiry(secs) => next.expiry = *secs,
        Action::SetTemporary(enabled) => next.temporary = *enabled,
        Action::Dissolve => next.dissolved = true,
    }
    Ok(next)
}

fn may(state: &GroupState, author: &Username, role: Role, action: &Action) -> bool {
    let permissions = &state.permissions;
    match action {
        Action::Rename(_) => role >= permissions.rename,
        Action::Add { .. } => role >= permissions.invite,
        Action::SetExpiry(_) | Action::SetTemporary(_) => role >= permissions.settings,
        Action::SetPermissions(_) | Action::Dissolve => role == Role::Owner,
        // The owner stops being it only by giving the place to someone else.
        Action::SetRole { username, .. } => {
            role == Role::Owner && username != author && find(state, username).is_some()
        }
        Action::Remove(username) if username == author => role != Role::Owner,
        Action::Remove(username) => {
            role >= Role::Admin && find(state, username).is_some_and(|other| other.role < role)
        }
    }
}

fn change_bytes(server: &ServerName, change: &Change) -> Result<Vec<u8>> {
    let action = postcard::to_allocvec(&change.action).map_err(|_| Error::Encryption)?;
    Ok(signing::encode(
        signing::GROUP_CHANGE,
        &[
            server.as_str().as_bytes(),
            &change.group,
            &change.revision.to_be_bytes(),
            &change.previous,
            change.author.as_str().as_bytes(),
            &action,
            &change.state,
        ],
    )?)
}

fn hash_state(group: &GroupId, state: &GroupState) -> Result<Hash> {
    let state = postcard::to_allocvec(state).map_err(|_| Error::Encryption)?;
    let bytes = signing::encode(signing::GROUP_STATE, &[group, &state])?;
    Ok(Sha256::digest(bytes).into())
}

impl Profile {
    pub fn create_group(&mut self, name: GroupName) -> Result<GroupId> {
        let group = random()?;
        let chain = Chain::create(group, name, &self.username, &self.keys)?;
        self.store
            .transaction(|records| records.insert_group(&chain))?;
        Ok(group)
    }

    pub fn groups(&mut self) -> Result<Vec<Chain>> {
        let groups = self.store.transaction(|records| records.groups())?;
        Ok(groups.into_iter().map(|(_, chain)| chain).collect())
    }

    /// Changes a group and returns the change, to send it to the other members.
    pub fn change_group(&mut self, group: &GroupId, action: Action) -> Result<SignedChange> {
        let server = self.server().clone();
        let author = self.username.clone();
        self.store.transaction(|records| {
            let (id, mut chain) = records.group(group)?;
            let account = records.account()?.account;
            let change = chain.propose(&account, &server, &author, action)?;
            records.save_group(id, &chain)?;
            Ok(change)
        })
    }

    /// See [`Chain::receive`].
    pub fn receive_group_changes(
        &mut self,
        group: &GroupId,
        changes: &[SignedChange],
    ) -> Result<Outcome> {
        let server = self.server().clone();
        self.store.transaction(|records| {
            let (id, mut chain) = records.group(group)?;
            let outcome = chain.receive(&server, changes)?;
            if matches!(outcome, Outcome::Extended | Outcome::Replaced(_)) {
                records.save_group(id, &chain)?;
            }
            Ok(outcome)
        })
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;
    use shsh_proto::group::Action::*;

    use super::*;
    use crate::identity::identity_keys;

    /// The owner, two admins and two members.
    const NAMES: [&str; 5] = ["ana", "beto", "caro", "dani", "eli"];

    struct World {
        server: ServerName,
        accounts: Vec<Account>,
        start: Chain,
    }

    fn user(index: usize) -> Username {
        NAMES[index].parse().unwrap()
    }

    fn name(value: &str) -> GroupName {
        value.to_owned().try_into().unwrap()
    }

    impl World {
        fn new() -> Self {
            let server = "chat.example.org".parse().unwrap();
            let accounts: Vec<_> = NAMES.iter().map(|_| Account::new()).collect();
            let keys = identity_keys(&accounts[0]);
            let start = Chain::create([7; 16], name("viaje"), &user(0), &keys).unwrap();
            let mut world = Self {
                server,
                accounts,
                start,
            };
            let mut start = world.start.clone();
            for index in 1..NAMES.len() {
                let action = Add {
                    username: user(index),
                    keys: identity_keys(&world.accounts[index]),
                };
                world.act(&mut start, 0, action).unwrap();
            }
            for index in [1, 2] {
                world.act(&mut start, 0, role(index, Role::Admin)).unwrap();
            }
            world.start = start;
            world
        }

        fn act(&self, chain: &mut Chain, author: usize, action: Action) -> Result<SignedChange> {
            chain.propose(&self.accounts[author], &self.server, &user(author), action)
        }

        fn receive(&self, chain: &mut Chain, changes: &[SignedChange]) -> Result<Outcome> {
            chain.receive(&self.server, changes)
        }
    }

    fn role(index: usize, role: Role) -> Action {
        SetRole {
            username: user(index),
            role,
        }
    }

    #[test]
    fn everyone_follows_the_same_changes() {
        let world = World::new();
        let (mut mine, mut theirs) = (world.start.clone(), world.start.clone());
        let first = world.act(&mut mine, 1, Rename(name("sur"))).unwrap();
        let second = world.act(&mut mine, 0, SetTemporary(true)).unwrap();

        let later = std::slice::from_ref(&second);
        assert_eq!(world.receive(&mut theirs, later).unwrap(), Outcome::Missing);
        assert_eq!(theirs, world.start);
        let both = [first, second];
        assert_eq!(mine.changes_after(theirs.hash()), both);
        assert_eq!(
            world.receive(&mut theirs, &both).unwrap(),
            Outcome::Extended
        );
        assert_eq!(world.receive(&mut theirs, &both).unwrap(), Outcome::Known);
        assert_eq!(theirs, mine);
        assert_eq!(mine.changes_after(theirs.hash()), []);
    }

    #[test]
    fn each_role_does_only_what_it_may() {
        let world = World::new();
        let new = || Add {
            username: "fede".parse().unwrap(),
            keys: identity_keys(&Account::new()),
        };
        let allowed = [
            (0, SetPermissions(Permissions::OPEN)),
            (0, role(3, Role::Owner)),
            (0, Remove(user(1))),
            (0, Dissolve),
            (1, new()),
            (1, Rename(name("sur"))),
            (1, SetExpiry(Some(60))),
            (1, Remove(user(3))),
            (1, Remove(user(1))),
            (3, Remove(user(3))),
        ];
        for (author, action) in allowed {
            let result = world.act(&mut world.start.clone(), author, action.clone());
            assert!(result.is_ok(), "{author} {action:?}");
        }

        let forbidden = [
            (0, Remove(user(0))),
            (0, role(0, Role::Member)),
            (1, SetPermissions(Permissions::OPEN)),
            (1, role(1, Role::Owner)),
            (1, role(3, Role::Admin)),
            (1, Remove(user(0))),
            (1, Remove(user(2))),
            (1, Dissolve),
            (3, new()),
            (3, Rename(name("sur"))),
            (3, SetTemporary(true)),
            (3, Remove(user(4))),
        ];
        for (author, action) in forbidden {
            let mut chain = world.start.clone();
            let result = world.act(&mut chain, author, action.clone());
            assert!(
                matches!(result, Err(Error::NotAllowedInGroup)),
                "{author} {action:?}"
            );
            assert_eq!(chain, world.start);
        }
    }

    #[test]
    fn an_open_group_lets_members_do_the_rest() {
        let world = World::new();
        let mut chain = world.start.clone();
        world
            .act(&mut chain, 0, SetPermissions(Permissions::OPEN))
            .unwrap();
        world.act(&mut chain, 3, Rename(name("sur"))).unwrap();
        world.act(&mut chain, 3, SetExpiry(Some(60))).unwrap();
        assert!(world.act(&mut chain, 3, Remove(user(4))).is_err());
        assert!(world.act(&mut chain, 3, Dissolve).is_err());
    }

    #[test]
    fn there_is_always_one_owner() {
        let world = World::new();
        let mut chain = world.start.clone();
        world.act(&mut chain, 0, role(3, Role::Owner)).unwrap();
        let roles: Vec<_> = chain.state().members.iter().map(|m| m.role).collect();
        assert_eq!(
            roles,
            [
                Role::Admin,
                Role::Admin,
                Role::Admin,
                Role::Owner,
                Role::Member
            ]
        );
        assert!(world.act(&mut chain, 0, Dissolve).is_err());
        world.act(&mut chain, 3, Dissolve).unwrap();
        assert!(world.act(&mut chain, 3, Rename(name("sur"))).is_err());
    }

    #[test]
    fn a_change_that_was_altered_or_forged_is_rejected() {
        let world = World::new();
        let mut ahead = world.start.clone();
        let good = world.act(&mut ahead, 1, Rename(name("sur"))).unwrap();

        let mut altered = Vec::new();
        for edit in [
            |c: &mut Change| c.action = Rename(name("norte")),
            |c: &mut Change| c.author = user(2),
            |c: &mut Change| c.author = "nadie".parse().unwrap(),
            |c: &mut Change| c.group = [8; 16],
            |c: &mut Change| c.revision += 1,
            |c: &mut Change| c.state[0] ^= 1,
        ] {
            let mut change = good.clone();
            edit(&mut change.change);
            altered.push(change);
        }
        let mut signature = good.clone();
        signature.signature.0[0] ^= 1;
        altered.push(signature);

        for change in altered {
            let mut chain = world.start.clone();
            assert!(world.receive(&mut chain, &[change]).is_err());
            assert_eq!(chain, world.start);
        }

        // Signed for another server, or with the right name and the key of someone else.
        let mut chain = world.start.clone();
        let other = "otro.example.org".parse().unwrap();
        assert!(chain.receive(&other, std::slice::from_ref(&good)).is_err());
        let forged = world
            .start
            .clone()
            .propose(
                &world.accounts[3],
                &world.server,
                &user(1),
                Rename(name("sur")),
            )
            .unwrap();
        assert!(world.receive(&mut chain, &[forged]).is_err());
        assert_eq!(
            world.receive(&mut chain, &[good]).unwrap(),
            Outcome::Extended
        );
    }

    #[test]
    fn a_modified_client_cannot_do_what_its_role_forbids() {
        let world = World::new();
        // The state is right and the signature too. Only the role is not.
        let mut state = world.start.state().clone();
        state.members[3].role = Role::Admin;
        let change = Change {
            group: *world.start.group(),
            revision: world.start.revision() + 1,
            previous: *world.start.hash(),
            author: user(3),
            action: role(3, Role::Admin),
            state: hash_state(world.start.group(), &state).unwrap(),
        };
        let bytes = change_bytes(&world.server, &change).unwrap();
        let signed = SignedChange {
            change,
            signature: Signature(world.accounts[3].sign(bytes).to_bytes()),
        };
        let mut chain = world.start.clone();
        assert!(matches!(
            world.receive(&mut chain, &[signed]),
            Err(Error::NotAllowedInGroup)
        ));
    }

    #[test]
    fn nobody_undoes_their_removal_with_an_old_branch() {
        let world = World::new();
        // The one who is removed, and who removes them.
        for (removed, by) in [(3, 1), (1, 0)] {
            let mut chain = world.start.clone();
            // Something of the same role goes first, so that a lower hash could win.
            world.act(&mut chain, 2, Rename(name("sur"))).unwrap();
            world.act(&mut chain, by, Remove(user(removed))).unwrap();
            for attempt in 0..20 {
                let mut old = world.start.clone();
                let mut branch = Vec::new();
                for step in 0..3 {
                    let action = if removed == 1 {
                        Rename(name(&format!("{attempt} {step}")))
                    } else {
                        Remove(user(removed))
                    };
                    match world.act(&mut old, removed, action) {
                        Ok(change) => branch.push(change),
                        Err(_) => break,
                    }
                }
                let before = chain.clone();
                assert_eq!(world.receive(&mut chain, &branch).unwrap(), Outcome::Lost);
                assert_eq!(chain, before);
            }
        }
    }

    #[test]
    fn two_branches_of_the_owner_are_reported() {
        let world = World::new();
        let (mut mine, mut theirs) = (world.start.clone(), world.start.clone());
        world.act(&mut mine, 0, Rename(name("sur"))).unwrap();
        let other = world.act(&mut theirs, 0, Rename(name("norte"))).unwrap();
        let before = mine.clone();
        let outcome = world.receive(&mut mine, &[other]).unwrap();
        assert_eq!(outcome, Outcome::Contradiction);
        assert_eq!(mine, before);
    }

    #[test]
    fn old_changes_are_forgotten() {
        let world = World::new();
        let mut chain = world.start.clone();
        let first = world.act(&mut chain, 1, SetTemporary(true)).unwrap();
        for step in 0..MAX_CHANGES {
            world
                .act(&mut chain, 1, SetTemporary(step % 2 == 0))
                .unwrap();
        }
        assert_eq!(chain.changes.len(), MAX_CHANGES);
        assert_eq!(chain.base.hash, chain.changes[0].change.previous);
        // A branch from before that point cannot replace anything.
        let mut old = world.start.clone();
        let late = world.act(&mut old, 0, Rename(name("sur"))).unwrap();
        for change in [first, late] {
            assert_eq!(
                world.receive(&mut chain, &[change]).unwrap(),
                Outcome::Missing
            );
        }
    }

    #[test]
    fn a_full_group_takes_nobody_else() {
        let world = World::new();
        let mut chain = world.start.clone();
        let add = |index: usize| Add {
            username: format!("user_{index}").parse().unwrap(),
            keys: identity_keys(&world.accounts[4]),
        };
        for index in NAMES.len()..MAX_MEMBERS {
            world.act(&mut chain, 1, add(index)).unwrap();
        }
        assert!(matches!(
            world.act(&mut chain, 1, add(MAX_MEMBERS)),
            Err(Error::GroupFull)
        ));
    }

    /// Who makes a change on which of the branches that exist, and what they do.
    fn steps() -> impl Strategy<Value = Vec<(usize, prop::sample::Index, u8)>> {
        prop::collection::vec(
            (1..NAMES.len(), any::<prop::sample::Index>(), 0..6u8),
            1..12,
        )
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(200))]

        /// The owner makes changes only on one branch, as their program does.
        #[test]
        fn the_order_of_arrival_does_not_matter(
            steps in steps(),
            owner_at in any::<prop::sample::Index>(),
            shuffled in any::<prop::sample::Index>(),
        ) {
            let world = World::new();
            let mut open = world.start.clone();
            world.act(&mut open, 0, SetPermissions(Permissions::OPEN)).unwrap();
            let mut tips = vec![open.clone()];
            let owner_step = owner_at.index(steps.len());
            for (step, (author, on, what)) in steps.into_iter().enumerate() {
                let mut chain = tips[on.index(tips.len())].clone();
                let (author, action) = if step == owner_step {
                    (0, Remove(user(author)))
                } else {
                    let action = match what {
                        0 | 1 => Rename(name(&step.to_string())),
                        2 => SetExpiry(Some(u32::try_from(step).unwrap())),
                        3 => SetTemporary(true),
                        4 => Remove(user(author)),
                        _ => Remove(user(4)),
                    };
                    (author, action)
                };
                if world.act(&mut chain, author, action).is_ok() {
                    tips.push(chain);
                }
            }

            let deliver = |order: &[Chain]| {
                let mut chain = open.clone();
                for tip in order {
                    let branch = tip.changes_after(open.hash());
                    let outcome = world.receive(&mut chain, branch).unwrap();
                    assert_ne!(outcome, Outcome::Missing);
                    assert_ne!(outcome, Outcome::Contradiction);
                }
                chain
            };
            let expected = deliver(&tips);
            let from = shuffled.index(tips.len());
            tips.rotate_left(from);
            prop_assert_eq!(&deliver(&tips), &expected);
            tips.reverse();
            prop_assert_eq!(&deliver(&tips), &expected);
            // Seeing everything again changes nothing.
            tips.push(expected.clone());
            prop_assert_eq!(&deliver(&tips), &expected);
        }
    }
}
