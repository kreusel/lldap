//! In-memory resolution of the group-to-group ("nested group") membership graph.
//!
//! Nested membership is resolved in Rust rather than through a recursive SQL query
//! (`WITH RECURSIVE`) because LLDAP supports SQLite, MySQL and PostgreSQL through the same
//! query-building code, and recursive CTE syntax/limits differ enough between those three
//! that keeping it portable in `sea-query` is more trouble than it's worth. Deployments are
//! expected to have at most a few thousand groups, so loading the whole edge set into memory
//! for each resolution is cheap.

use std::collections::{HashMap, HashSet, VecDeque};

use lldap_domain::types::GroupId;
use lldap_domain_model::{error::Result, model};
use sea_orm::{ConnectionTrait, EntityTrait};

/// A snapshot of the `group_memberships` table (edges are `child_group_id -> parent_group_id`,
/// i.e. "child is a member of parent"), indexed both ways for fast traversal.
pub(crate) struct GroupGraph {
    /// child_group_id -> the groups it is directly a member of.
    parents_of: HashMap<GroupId, Vec<GroupId>>,
    /// parent_group_id -> the groups directly nested inside it.
    children_of: HashMap<GroupId, Vec<GroupId>>,
}

impl GroupGraph {
    pub(crate) async fn load<C: ConnectionTrait>(conn: &C) -> Result<Self> {
        let mut parents_of: HashMap<GroupId, Vec<GroupId>> = HashMap::new();
        let mut children_of: HashMap<GroupId, Vec<GroupId>> = HashMap::new();
        for edge in model::GroupMembership::find().all(conn).await? {
            parents_of
                .entry(edge.child_group_id)
                .or_default()
                .push(edge.parent_group_id);
            children_of
                .entry(edge.parent_group_id)
                .or_default()
                .push(edge.child_group_id);
        }
        Ok(Self {
            parents_of,
            children_of,
        })
    }

    /// The transitive closure of `start` climbing up towards ancestors (groups that `start`
    /// is, directly or indirectly, a member of), including `start` itself. Used to answer
    /// "which groups is this user/group effectively a member of".
    pub(crate) fn ancestors(&self, start: impl IntoIterator<Item = GroupId>) -> HashSet<GroupId> {
        self.walk(start, &self.parents_of)
    }

    /// The transitive closure of `start` descending towards nested subgroups, including
    /// `start` itself. Used to answer "which groups are, directly or indirectly, members of
    /// this group".
    pub(crate) fn descendants(&self, start: impl IntoIterator<Item = GroupId>) -> HashSet<GroupId> {
        self.walk(start, &self.children_of)
    }

    /// The groups directly nested inside `group_id` (not their own descendants).
    pub(crate) fn direct_children_of(&self, group_id: GroupId) -> Vec<GroupId> {
        self.children_of.get(&group_id).cloned().unwrap_or_default()
    }

    /// Whether inserting a `child_group_id -> parent_group_id` edge (making `child_group_id` a
    /// member of `parent_group_id`) would introduce a cycle given the currently loaded graph.
    /// This is the case exactly when `child_group_id` is already (transitively) an ancestor of
    /// `parent_group_id`, or the two are the same group.
    pub(crate) fn would_create_cycle(
        &self,
        child_group_id: GroupId,
        parent_group_id: GroupId,
    ) -> bool {
        child_group_id == parent_group_id
            || self.ancestors([parent_group_id]).contains(&child_group_id)
    }

    /// Breadth-first traversal, guarding against cycles (which shouldn't exist given
    /// `would_create_cycle` is checked on every write, but a defensive visited-set costs
    /// nothing and protects against data that predates that check).
    fn walk(
        &self,
        start: impl IntoIterator<Item = GroupId>,
        edges: &HashMap<GroupId, Vec<GroupId>>,
    ) -> HashSet<GroupId> {
        let mut visited = HashSet::new();
        let mut queue = VecDeque::from_iter(start);
        while let Some(group_id) = queue.pop_front() {
            if !visited.insert(group_id) {
                continue;
            }
            for &next in edges.get(&group_id).into_iter().flatten() {
                if !visited.contains(&next) {
                    queue.push_back(next);
                }
            }
        }
        visited
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn graph_from_edges(edges: &[(i32, i32)]) -> GroupGraph {
        let mut parents_of: HashMap<GroupId, Vec<GroupId>> = HashMap::new();
        let mut children_of: HashMap<GroupId, Vec<GroupId>> = HashMap::new();
        for &(child, parent) in edges {
            parents_of
                .entry(GroupId(child))
                .or_default()
                .push(GroupId(parent));
            children_of
                .entry(GroupId(parent))
                .or_default()
                .push(GroupId(child));
        }
        GroupGraph {
            parents_of,
            children_of,
        }
    }

    #[test]
    fn test_ancestors_three_levels() {
        // C is a member of B, B is a member of A.
        let graph = graph_from_edges(&[(3, 2), (2, 1)]);
        let mut ancestors: Vec<i32> = graph
            .ancestors([GroupId(3)])
            .into_iter()
            .map(|g| g.0)
            .collect();
        ancestors.sort();
        assert_eq!(ancestors, vec![1, 2, 3]);
    }

    #[test]
    fn test_descendants_three_levels() {
        let graph = graph_from_edges(&[(3, 2), (2, 1)]);
        let mut descendants: Vec<i32> = graph
            .descendants([GroupId(1)])
            .into_iter()
            .map(|g| g.0)
            .collect();
        descendants.sort();
        assert_eq!(descendants, vec![1, 2, 3]);
    }

    #[test]
    fn test_unrelated_group_not_included() {
        let graph = graph_from_edges(&[(3, 2), (2, 1)]);
        let ancestors = graph.ancestors([GroupId(3)]);
        assert!(!ancestors.contains(&GroupId(42)));
    }

    #[test]
    fn test_would_create_cycle_direct_self_reference() {
        let graph = graph_from_edges(&[]);
        assert!(graph.would_create_cycle(GroupId(1), GroupId(1)));
    }

    #[test]
    fn test_would_create_cycle_transitive() {
        // C is a member of B, B is a member of A. Making A a member of C would close the loop.
        let graph = graph_from_edges(&[(3, 2), (2, 1)]);
        assert!(graph.would_create_cycle(GroupId(1), GroupId(3)));
    }

    #[test]
    fn test_would_not_create_cycle_for_unrelated_groups() {
        let graph = graph_from_edges(&[(3, 2), (2, 1)]);
        assert!(!graph.would_create_cycle(GroupId(4), GroupId(1)));
    }

    #[test]
    fn test_walk_survives_pre_existing_cycle() {
        // Defensive check: even if a cycle somehow existed in the data, traversal terminates.
        let graph = graph_from_edges(&[(1, 2), (2, 1)]);
        let mut ancestors: Vec<i32> = graph
            .ancestors([GroupId(1)])
            .into_iter()
            .map(|g| g.0)
            .collect();
        ancestors.sort();
        assert_eq!(ancestors, vec![1, 2]);
    }
}
