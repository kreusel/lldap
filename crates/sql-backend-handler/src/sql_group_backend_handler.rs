use crate::{group_graph::GroupGraph, sql_backend_handler::SqlBackendHandler, sql_tables::DbConnection};
use async_trait::async_trait;
use lldap_access_control::UserReadableBackendHandler;
use lldap_domain::{
    requests::{CreateGroupRequest, UpdateGroupRequest},
    types::{AttributeName, Group, GroupDetails, GroupId, Serialized, Uuid},
};
use lldap_domain_handlers::handler::{
    GroupBackendHandler, GroupListerBackendHandler, GroupRequestFilter,
};
use lldap_domain_model::{
    error::{DomainError, Result},
    model::{self, GroupColumn, MembershipColumn, deserialize},
};
use sea_orm::{
    ActiveModelTrait, ColumnTrait, DatabaseTransaction, EntityTrait, QueryFilter, QueryOrder,
    QuerySelect, QueryTrait, Set, TransactionTrait,
    sea_query::{Alias, Cond, Expr, Func, IntoCondition, OnConflict, SimpleExpr},
};
use std::{
    collections::{HashMap, HashSet},
    future::Future,
    pin::Pin,
};
use tracing::instrument;

fn attribute_condition(name: AttributeName, value: Option<Serialized>) -> Cond {
    Expr::in_subquery(
        Expr::col(GroupColumn::GroupId.as_column_ref()),
        model::GroupAttributes::find()
            .select_only()
            .column(model::GroupAttributesColumn::GroupId)
            .filter(model::GroupAttributesColumn::AttributeName.eq(name))
            .filter(
                value
                    .map(|value| model::GroupAttributesColumn::Value.eq(value))
                    .unwrap_or_else(|| SimpleExpr::Value(true.into())),
            )
            .into_query(),
    )
    .into_condition()
}

fn get_group_filter_expr(filter: GroupRequestFilter) -> Cond {
    use GroupRequestFilter::*;
    let group_table = Alias::new("groups");
    fn bool_to_expr(b: bool) -> Cond {
        SimpleExpr::Value(b.into()).into_condition()
    }
    fn get_repeated_filter(
        fs: Vec<GroupRequestFilter>,
        condition: Cond,
        default_value: bool,
    ) -> Cond {
        if fs.is_empty() {
            bool_to_expr(default_value)
        } else {
            fs.into_iter()
                .map(get_group_filter_expr)
                .fold(condition, Cond::add)
        }
    }
    match filter {
        True => bool_to_expr(true),
        False => bool_to_expr(false),
        And(fs) => get_repeated_filter(fs, Cond::all(), true),
        Or(fs) => get_repeated_filter(fs, Cond::any(), false),
        Not(f) => get_group_filter_expr(*f).not(),
        DisplayName(name) => GroupColumn::LowercaseDisplayName
            .eq(name.as_str().to_lowercase())
            .into_condition(),
        GroupId(id) => GroupColumn::GroupId.eq(id.0).into_condition(),
        Uuid(uuid) => GroupColumn::Uuid.eq(uuid.to_string()).into_condition(),
        // WHERE (group_id in (SELECT group_id FROM memberships WHERE user_id = user))
        Member(user) => GroupColumn::GroupId
            .in_subquery(
                model::Membership::find()
                    .select_only()
                    .column(MembershipColumn::GroupId)
                    .filter(MembershipColumn::UserId.eq(user))
                    .into_query(),
            )
            .into_condition(),
        DisplayNameSubString(filter) => SimpleExpr::FunctionCall(Func::lower(Expr::col((
            group_table,
            GroupColumn::LowercaseDisplayName,
        ))))
        .like(filter.to_sql_filter())
        .into_condition(),
        AttributeEquality(name, value) => attribute_condition(name, Some(value.into())),
        CustomAttributePresent(name) => attribute_condition(name, None),
    }
}

#[async_trait]
impl GroupListerBackendHandler for SqlBackendHandler {
    #[instrument(skip(self), level = "debug", ret, err)]
    async fn list_groups(&self, filters: Option<GroupRequestFilter>) -> Result<Vec<Group>> {
        let group_graph = GroupGraph::load(&self.sql_pool).await?;
        let filters = match filters {
            Some(f) => Some(resolve_nested_group_filter(&self.sql_pool, &group_graph, f).await?),
            None => None,
        };
        let filters = filters
            .map(|f| {
                GroupColumn::GroupId
                    .in_subquery(
                        model::Group::find()
                            .find_also_linked(model::memberships::GroupToUser)
                            .select_only()
                            .column(GroupColumn::GroupId)
                            .filter(get_group_filter_expr(f))
                            .into_query(),
                    )
                    .into_condition()
            })
            .unwrap_or_else(|| SimpleExpr::Value(true.into()).into_condition());
        let results = model::Group::find()
            .order_by_asc(GroupColumn::GroupId)
            .find_with_related(model::Membership)
            .filter(filters.clone())
            .all(&self.sql_pool)
            .await?;
        let mut groups: Vec<_> = results
            .into_iter()
            .map(|(group, users)| {
                let users: Vec<_> = users.into_iter().map(|u| u.user_id).collect();
                Group {
                    users,
                    ..group.into()
                }
            })
            .collect();
        // Populate each group's direct child groups (nested membership), e.g. for the LDAP
        // `member`/`uniqueMember` attributes to expose subgroups alongside member users.
        let all_child_ids: HashSet<GroupId> = groups
            .iter()
            .flat_map(|g| group_graph.direct_children_of(g.id))
            .collect();
        let child_group_details: HashMap<GroupId, GroupDetails> = if all_child_ids.is_empty() {
            HashMap::new()
        } else {
            model::Group::find()
                .filter(GroupColumn::GroupId.is_in(all_child_ids))
                .all(&self.sql_pool)
                .await?
                .into_iter()
                .map(|g| (g.group_id, GroupDetails::from(g)))
                .collect()
        };
        for group in groups.iter_mut() {
            let mut children: Vec<GroupDetails> = group_graph
                .direct_children_of(group.id)
                .into_iter()
                .filter_map(|id| child_group_details.get(&id).cloned())
                .collect();
            children.sort_by(|a, b| a.display_name.cmp(&b.display_name));
            group.child_groups = children;
        }
        // TODO: should be wrapped in a transaction
        let schema = self.get_schema().await?;
        let attributes = model::GroupAttributes::find()
            .filter(
                model::GroupAttributesColumn::GroupId.in_subquery(
                    model::Group::find()
                        .filter(filters)
                        .select_only()
                        .column(model::groups::Column::GroupId)
                        .into_query(),
                ),
            )
            .order_by_asc(model::GroupAttributesColumn::GroupId)
            .order_by_asc(model::GroupAttributesColumn::AttributeName)
            .all(&self.sql_pool)
            .await?;
        let mut attributes_iter = attributes.into_iter().peekable();
        use itertools::Itertools; // For take_while_ref
        for group in groups.iter_mut() {
            group.attributes = attributes_iter
                .take_while_ref(|u| u.group_id == group.id)
                .map(|a| {
                    deserialize::deserialize_attribute(
                        a.attribute_name,
                        &a.value,
                        &schema.get_schema().group_attributes,
                    )
                })
                .collect::<Result<Vec<_>>>()?;
        }
        groups.sort_by(|g1, g2| g1.display_name.cmp(&g2.display_name));
        Ok(groups)
    }
}

/// Rewrites `Member(user)` nodes into an `Or` of `GroupId` matches against the full set of
/// groups `user` is, directly or transitively (through nested groups), a member of. This lets
/// LDAP filters like `(member=uid=bob,...)` find groups bob belongs to via a subgroup, without
/// requiring a recursive SQL query.
fn resolve_nested_group_filter<'a>(
    conn: &'a DbConnection,
    graph: &'a GroupGraph,
    filter: GroupRequestFilter,
) -> Pin<Box<dyn Future<Output = Result<GroupRequestFilter>> + Send + 'a>> {
    Box::pin(async move {
        // Deliberately not `use GroupRequestFilter::*` here: the `GroupId` variant would
        // shadow the `lldap_domain::types::GroupId` struct used below.
        Ok(match filter {
            GroupRequestFilter::And(fs) => {
                GroupRequestFilter::And(resolve_nested_group_filters(conn, graph, fs).await?)
            }
            GroupRequestFilter::Or(fs) => {
                GroupRequestFilter::Or(resolve_nested_group_filters(conn, graph, fs).await?)
            }
            GroupRequestFilter::Not(f) => GroupRequestFilter::Not(Box::new(
                resolve_nested_group_filter(conn, graph, *f).await?,
            )),
            GroupRequestFilter::Member(user_id) => {
                let direct_group_ids = model::Membership::find()
                    .filter(MembershipColumn::UserId.eq(user_id))
                    .all(conn)
                    .await?
                    .into_iter()
                    .map(|m| m.group_id);
                let mut matching_ids: Vec<GroupId> =
                    graph.ancestors(direct_group_ids).into_iter().collect();
                matching_ids.sort_by_key(|id| id.0);
                GroupRequestFilter::Or(
                    matching_ids
                        .into_iter()
                        .map(GroupRequestFilter::GroupId)
                        .collect(),
                )
            }
            other => other,
        })
    })
}

async fn resolve_nested_group_filters(
    conn: &DbConnection,
    graph: &GroupGraph,
    filters: Vec<GroupRequestFilter>,
) -> Result<Vec<GroupRequestFilter>> {
    let mut resolved = Vec::with_capacity(filters.len());
    for filter in filters {
        resolved.push(resolve_nested_group_filter(conn, graph, filter).await?);
    }
    Ok(resolved)
}

#[async_trait]
impl GroupBackendHandler for SqlBackendHandler {
    #[instrument(skip(self), level = "debug", ret, err)]
    async fn get_group_details(&self, group_id: GroupId) -> Result<GroupDetails> {
        let mut group_details = model::Group::find_by_id(group_id)
            .one(&self.sql_pool)
            .await?
            .map(Into::<GroupDetails>::into)
            .ok_or_else(|| DomainError::EntityNotFound(format!("{group_id:?}")))?;
        let attributes = model::GroupAttributes::find()
            .filter(model::GroupAttributesColumn::GroupId.eq(group_details.group_id))
            .order_by_asc(model::GroupAttributesColumn::AttributeName)
            .all(&self.sql_pool)
            .await?;
        let schema = self.get_schema().await?;
        group_details.attributes = attributes
            .into_iter()
            .map(|a| {
                deserialize::deserialize_attribute(
                    a.attribute_name,
                    &a.value,
                    &schema.get_schema().group_attributes,
                )
            })
            .collect::<Result<Vec<_>>>()?;
        Ok(group_details)
    }

    #[instrument(skip(self), level = "debug", err, fields(group_id = ?request.group_id))]
    async fn update_group(&self, request: UpdateGroupRequest) -> Result<()> {
        Ok(self
            .sql_pool
            .transaction::<_, (), DomainError>(|transaction| {
                Box::pin(
                    async move { Self::update_group_with_transaction(request, transaction).await },
                )
            })
            .await?)
    }

    #[instrument(skip(self), level = "debug", ret, err)]
    async fn create_group(&self, request: CreateGroupRequest) -> Result<GroupId> {
        let now = chrono::Utc::now().naive_utc();
        let uuid = Uuid::from_name_and_date(request.display_name.as_str(), &now);
        let lower_display_name = request.display_name.as_str().to_lowercase();
        let new_group = model::groups::ActiveModel {
            display_name: Set(request.display_name),
            lowercase_display_name: Set(lower_display_name),
            creation_date: Set(now),
            uuid: Set(uuid),
            modified_date: Set(now),
            ..Default::default()
        };
        Ok(self
            .sql_pool
            .transaction::<_, GroupId, DomainError>(|transaction| {
                Box::pin(async move {
                    let schema = Self::get_schema_with_transaction(transaction).await?;
                    let group_id = new_group.insert(transaction).await?.group_id;
                    let mut new_group_attributes = Vec::new();
                    for attribute in request.attributes {
                        if schema
                            .group_attributes
                            .get_attribute_type(&attribute.name)
                            .is_some()
                        {
                            new_group_attributes.push(model::group_attributes::ActiveModel {
                                group_id: Set(group_id),
                                attribute_name: Set(attribute.name),
                                value: Set(attribute.value.into()),
                            });
                        } else {
                            return Err(DomainError::InternalError(format!(
                                "Attribute name {} doesn't exist in the group schema,
                                    yet was attempted to be inserted in the database",
                                &attribute.name
                            )));
                        }
                    }
                    if !new_group_attributes.is_empty() {
                        model::GroupAttributes::insert_many(new_group_attributes)
                            .exec(transaction)
                            .await?;
                    }
                    Ok(group_id)
                })
            })
            .await?)
    }

    #[instrument(skip(self), level = "debug", err)]
    async fn delete_group(&self, group_id: GroupId) -> Result<()> {
        let res = model::Group::delete_by_id(group_id)
            .exec(&self.sql_pool)
            .await?;
        if res.rows_affected == 0 {
            return Err(DomainError::EntityNotFound(format!(
                "No such group: '{group_id:?}'"
            )));
        }
        Ok(())
    }

    #[instrument(skip(self), level = "debug", err, fields(child_group_id, parent_group_id))]
    async fn add_group_to_group(
        &self,
        child_group_id: GroupId,
        parent_group_id: GroupId,
    ) -> Result<()> {
        self.sql_pool
            .transaction::<_, (), DomainError>(|transaction| {
                Box::pin(async move {
                    let graph = GroupGraph::load(transaction).await?;
                    if graph.would_create_cycle(child_group_id, parent_group_id) {
                        return Err(DomainError::GroupMembershipCycle {
                            child_group_id,
                            parent_group_id,
                        });
                    }
                    let new_membership = model::group_memberships::ActiveModel {
                        child_group_id: Set(child_group_id),
                        parent_group_id: Set(parent_group_id),
                    };
                    new_membership.insert(transaction).await?;

                    let now = chrono::Utc::now().naive_utc();
                    for group_id in [child_group_id, parent_group_id] {
                        model::groups::ActiveModel {
                            group_id: Set(group_id),
                            modified_date: Set(now),
                            ..Default::default()
                        }
                        .update(transaction)
                        .await?;
                    }
                    Ok(())
                })
            })
            .await?;
        Ok(())
    }

    #[instrument(skip(self), level = "debug", err, fields(child_group_id, parent_group_id))]
    async fn remove_group_from_group(
        &self,
        child_group_id: GroupId,
        parent_group_id: GroupId,
    ) -> Result<()> {
        self.sql_pool
            .transaction::<_, _, sea_orm::DbErr>(|transaction| {
                Box::pin(async move {
                    let res =
                        model::GroupMembership::delete_by_id((child_group_id, parent_group_id))
                            .exec(transaction)
                            .await?;
                    if res.rows_affected == 0 {
                        return Err(sea_orm::DbErr::Custom(format!(
                            "No such group membership: '{child_group_id:?}' -> '{parent_group_id:?}'"
                        )));
                    }

                    let now = chrono::Utc::now().naive_utc();
                    for group_id in [child_group_id, parent_group_id] {
                        model::groups::ActiveModel {
                            group_id: Set(group_id),
                            modified_date: Set(now),
                            ..Default::default()
                        }
                        .update(transaction)
                        .await?;
                    }
                    Ok(())
                })
            })
            .await
            .map_err(|e| match e {
                sea_orm::TransactionError::Connection(sea_orm::DbErr::Custom(msg)) => {
                    DomainError::EntityNotFound(msg)
                }
                sea_orm::TransactionError::Transaction(sea_orm::DbErr::Custom(msg)) => {
                    DomainError::EntityNotFound(msg)
                }
                sea_orm::TransactionError::Connection(e) => DomainError::DatabaseError(e),
                sea_orm::TransactionError::Transaction(e) => DomainError::DatabaseError(e),
            })?;
        Ok(())
    }
}

impl SqlBackendHandler {
    async fn update_group_with_transaction(
        request: UpdateGroupRequest,
        transaction: &DatabaseTransaction,
    ) -> Result<()> {
        let lower_display_name = request
            .display_name
            .as_ref()
            .map(|s| s.as_str().to_lowercase());
        let now = chrono::Utc::now().naive_utc();
        let update_group = model::groups::ActiveModel {
            group_id: Set(request.group_id),
            display_name: request.display_name.map(Set).unwrap_or_default(),
            lowercase_display_name: lower_display_name.map(Set).unwrap_or_default(),
            modified_date: Set(now),
            ..Default::default()
        };
        update_group.update(transaction).await?;
        let mut update_group_attributes = Vec::new();
        let mut remove_group_attributes = Vec::new();
        let schema = Self::get_schema_with_transaction(transaction).await?;
        for attribute in request.insert_attributes {
            if schema
                .group_attributes
                .get_attribute_type(&attribute.name)
                .is_some()
            {
                update_group_attributes.push(model::group_attributes::ActiveModel {
                    group_id: Set(request.group_id),
                    attribute_name: Set(attribute.name.to_owned()),
                    value: Set(attribute.value.into()),
                });
            } else {
                return Err(DomainError::InternalError(format!(
                    "Group attribute name {} doesn't exist in the schema, yet was attempted to be inserted in the database",
                    &attribute.name
                )));
            }
        }
        for attribute in request.delete_attributes {
            if schema
                .group_attributes
                .get_attribute_type(&attribute)
                .is_some()
            {
                remove_group_attributes.push(attribute);
            } else {
                return Err(DomainError::InternalError(format!(
                    "Group attribute name {attribute} doesn't exist in the schema, yet was attempted to be removed from the database"
                )));
            }
        }
        if !remove_group_attributes.is_empty() {
            model::GroupAttributes::delete_many()
                .filter(model::GroupAttributesColumn::GroupId.eq(request.group_id))
                .filter(model::GroupAttributesColumn::AttributeName.is_in(remove_group_attributes))
                .exec(transaction)
                .await?;
        }
        if !update_group_attributes.is_empty() {
            model::GroupAttributes::insert_many(update_group_attributes)
                .on_conflict(
                    OnConflict::columns([
                        model::GroupAttributesColumn::GroupId,
                        model::GroupAttributesColumn::AttributeName,
                    ])
                    .update_column(model::GroupAttributesColumn::Value)
                    .to_owned(),
                )
                .exec(transaction)
                .await?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sql_backend_handler::tests::*;
    use lldap_auth::opaque::server::generate_random_private_key;
    use lldap_domain::{
        requests::CreateAttributeRequest,
        types::{Attribute, AttributeType, GroupName, UserId},
    };
    use lldap_domain_handlers::handler::{SchemaBackendHandler, SubStringFilter};
    use pretty_assertions::assert_eq;

    async fn get_group_ids(
        handler: &SqlBackendHandler,
        filters: Option<GroupRequestFilter>,
    ) -> Vec<GroupId> {
        handler
            .list_groups(filters)
            .await
            .unwrap()
            .into_iter()
            .map(|g| g.id)
            .collect::<Vec<_>>()
    }

    async fn get_group_names(
        handler: &SqlBackendHandler,
        filters: Option<GroupRequestFilter>,
    ) -> Vec<GroupName> {
        handler
            .list_groups(filters)
            .await
            .unwrap()
            .into_iter()
            .map(|g| g.display_name)
            .collect::<Vec<_>>()
    }

    #[tokio::test]
    async fn test_list_groups_no_filter() {
        let fixture = TestFixture::new().await;
        assert_eq!(
            get_group_names(&fixture.handler, None).await,
            vec![
                "Best Group".into(),
                "Empty Group".into(),
                "Worst Group".into()
            ]
        );
    }

    #[tokio::test]
    async fn test_list_groups_simple_filter() {
        let fixture = TestFixture::new().await;
        assert_eq!(
            get_group_names(
                &fixture.handler,
                Some(GroupRequestFilter::Or(vec![
                    GroupRequestFilter::DisplayName("Empty Group".into()),
                    GroupRequestFilter::Member(UserId::new("bob")),
                ]))
            )
            .await,
            vec!["Best Group".into(), "Empty Group".into()]
        );
    }

    #[tokio::test]
    async fn test_list_groups_case_insensitive_filter() {
        let fixture = TestFixture::new().await;
        assert_eq!(
            get_group_names(
                &fixture.handler,
                Some(GroupRequestFilter::DisplayName("eMpTy gRoup".into()),)
            )
            .await,
            vec!["Empty Group".into()]
        );
    }

    #[tokio::test]
    async fn test_list_groups_negation() {
        let fixture = TestFixture::new().await;
        assert_eq!(
            get_group_ids(
                &fixture.handler,
                Some(GroupRequestFilter::And(vec![
                    GroupRequestFilter::Not(Box::new(GroupRequestFilter::DisplayName(
                        "value".into()
                    ))),
                    GroupRequestFilter::GroupId(fixture.groups[0]),
                ]))
            )
            .await,
            vec![fixture.groups[0]]
        );
    }

    #[tokio::test]
    async fn test_list_groups_substring_filter() {
        let fixture = TestFixture::new().await;
        assert_eq!(
            get_group_ids(
                &fixture.handler,
                Some(GroupRequestFilter::DisplayNameSubString(SubStringFilter {
                    initial: Some("be".to_owned()),
                    any: vec!["sT".to_owned()],
                    final_: Some("P".to_owned()),
                })),
            )
            .await,
            // Best group
            vec![fixture.groups[0]]
        );
    }

    #[tokio::test]
    async fn test_list_groups_other_filter() {
        let fixture = TestFixture::new().await;
        fixture
            .handler
            .add_group_attribute(CreateAttributeRequest {
                name: "gid".into(),
                attribute_type: AttributeType::Integer,
                is_list: false,
                is_visible: true,
                is_editable: true,
            })
            .await
            .unwrap();
        fixture
            .handler
            .update_group(UpdateGroupRequest {
                group_id: fixture.groups[0],
                display_name: None,
                delete_attributes: Vec::new(),
                insert_attributes: vec![Attribute {
                    name: "gid".into(),
                    value: 512.into(),
                }],
            })
            .await
            .unwrap();
        assert_eq!(
            get_group_ids(
                &fixture.handler,
                Some(GroupRequestFilter::AttributeEquality(
                    AttributeName::from("gid"),
                    512.into(),
                )),
            )
            .await,
            vec![fixture.groups[0]]
        );
    }

    #[tokio::test]
    async fn test_get_group_details() {
        let fixture = TestFixture::new().await;
        let details = fixture
            .handler
            .get_group_details(fixture.groups[0])
            .await
            .unwrap();
        assert_eq!(details.group_id, fixture.groups[0]);
        assert_eq!(details.display_name, "Best Group".into());
        assert_eq!(
            get_group_ids(
                &fixture.handler,
                Some(GroupRequestFilter::Uuid(details.uuid))
            )
            .await,
            vec![fixture.groups[0]]
        );
    }

    #[tokio::test]
    async fn test_update_group() {
        let fixture = TestFixture::new().await;
        fixture
            .handler
            .update_group(UpdateGroupRequest {
                group_id: fixture.groups[0],
                display_name: Some("Awesomest Group".into()),
                delete_attributes: Vec::new(),
                insert_attributes: Vec::new(),
            })
            .await
            .unwrap();
        let details = fixture
            .handler
            .get_group_details(fixture.groups[0])
            .await
            .unwrap();
        assert_eq!(details.display_name, "Awesomest Group".into());
    }

    #[tokio::test]
    async fn test_delete_group() {
        let fixture = TestFixture::new().await;
        assert_eq!(
            get_group_ids(&fixture.handler, None).await,
            vec![fixture.groups[0], fixture.groups[2], fixture.groups[1]]
        );
        fixture
            .handler
            .delete_group(fixture.groups[0])
            .await
            .unwrap();
        assert_eq!(
            get_group_ids(&fixture.handler, None).await,
            vec![fixture.groups[2], fixture.groups[1]]
        );
    }

    #[tokio::test]
    async fn test_create_group() {
        let fixture = TestFixture::new().await;
        assert_eq!(
            get_group_ids(&fixture.handler, None).await,
            vec![fixture.groups[0], fixture.groups[2], fixture.groups[1]]
        );
        fixture
            .handler
            .add_group_attribute(CreateAttributeRequest {
                name: "new_attribute".into(),
                attribute_type: AttributeType::String,
                is_list: false,
                is_visible: true,
                is_editable: true,
            })
            .await
            .unwrap();
        let new_group_id = fixture
            .handler
            .create_group(CreateGroupRequest {
                display_name: "New Group".into(),
                attributes: vec![Attribute {
                    name: "new_attribute".into(),
                    value: "value".to_string().into(),
                }],
            })
            .await
            .unwrap();
        let group_details = fixture
            .handler
            .get_group_details(new_group_id)
            .await
            .unwrap();
        assert_eq!(group_details.display_name, "New Group".into());
        assert_eq!(
            group_details.attributes,
            vec![Attribute {
                name: "new_attribute".into(),
                value: "value".to_string().into(),
            }]
        );
    }

    #[tokio::test]
    async fn test_set_group_attributes() {
        let fixture = TestFixture::new().await;
        fixture
            .handler
            .add_group_attribute(CreateAttributeRequest {
                name: "new_attribute".into(),
                attribute_type: AttributeType::Integer,
                is_list: false,
                is_visible: true,
                is_editable: true,
            })
            .await
            .unwrap();
        let group_id = fixture.groups[0];
        let attributes = vec![Attribute {
            name: "new_attribute".into(),
            value: 42i64.into(),
        }];
        fixture
            .handler
            .update_group(UpdateGroupRequest {
                group_id,
                display_name: None,
                delete_attributes: Vec::new(),
                insert_attributes: attributes.clone(),
            })
            .await
            .unwrap();
        let details = fixture.handler.get_group_details(group_id).await.unwrap();
        assert_eq!(details.attributes, attributes);
        fixture
            .handler
            .update_group(UpdateGroupRequest {
                group_id,
                display_name: None,
                delete_attributes: vec!["new_attribute".into()],
                insert_attributes: Vec::new(),
            })
            .await
            .unwrap();
        let details = fixture.handler.get_group_details(group_id).await.unwrap();
        assert_eq!(details.attributes, Vec::new());
    }

    #[tokio::test]
    async fn test_create_group_duplicate_name() {
        let fixture = TestFixture::new().await;
        fixture
            .handler
            .create_group(CreateGroupRequest {
                display_name: "New Group".into(),
                ..Default::default()
            })
            .await
            .unwrap();
        fixture
            .handler
            .create_group(CreateGroupRequest {
                display_name: "neW group".into(),
                ..Default::default()
            })
            .await
            .unwrap_err();
    }

    /// Builds `grandparent > parent > child` (child is a member of parent, which is a member
    /// of grandparent) and adds `user_id` directly to `child` only.
    async fn setup_three_level_nested_groups(
        handler: &SqlBackendHandler,
        user_id: &str,
    ) -> [GroupId; 3] {
        let grandparent = insert_group(handler, "Grandparent").await;
        let parent = insert_group(handler, "Parent").await;
        let child = insert_group(handler, "Child").await;
        handler.add_group_to_group(child, parent).await.unwrap();
        handler
            .add_group_to_group(parent, grandparent)
            .await
            .unwrap();
        insert_membership(handler, child, user_id).await;
        [grandparent, parent, child]
    }

    #[tokio::test]
    async fn test_group_member_filter_matches_nested_membership() {
        let sql_pool = get_initialized_db().await;
        let handler = SqlBackendHandler::new(generate_random_private_key(), sql_pool);
        insert_user_no_password(&handler, "deep_user").await;
        setup_three_level_nested_groups(&handler, "deep_user").await;

        // "deep_user" is only a direct member of "Child", but should show up as a member of
        // every ancestor group too.
        assert_eq!(
            get_group_names(
                &handler,
                Some(GroupRequestFilter::Member(UserId::new("deep_user"))),
            )
            .await,
            vec!["Child".into(), "Grandparent".into(), "Parent".into()],
        );
    }

    #[tokio::test]
    async fn test_group_member_filter_does_not_match_unrelated_group() {
        let sql_pool = get_initialized_db().await;
        let handler = SqlBackendHandler::new(generate_random_private_key(), sql_pool);
        insert_user_no_password(&handler, "deep_user").await;
        setup_three_level_nested_groups(&handler, "deep_user").await;
        insert_group(&handler, "Unrelated").await;

        assert_eq!(
            get_group_names(
                &handler,
                Some(GroupRequestFilter::Member(UserId::new("deep_user"))),
            )
            .await,
            vec!["Child".into(), "Grandparent".into(), "Parent".into()],
        );
    }

    #[tokio::test]
    async fn test_list_groups_populates_direct_child_groups() {
        let sql_pool = get_initialized_db().await;
        let handler = SqlBackendHandler::new(generate_random_private_key(), sql_pool);
        insert_user_no_password(&handler, "deep_user").await;
        let [grandparent, parent, child] =
            setup_three_level_nested_groups(&handler, "deep_user").await;

        let groups = handler.list_groups(None).await.unwrap();
        let parent_group = groups.iter().find(|g| g.id == parent).unwrap();
        assert_eq!(
            parent_group
                .child_groups
                .iter()
                .map(|g| g.group_id)
                .collect::<Vec<_>>(),
            vec![child],
        );
        // Grandchildren aren't included: only direct membership.
        let grandparent_group = groups.iter().find(|g| g.id == grandparent).unwrap();
        assert_eq!(
            grandparent_group
                .child_groups
                .iter()
                .map(|g| g.group_id)
                .collect::<Vec<_>>(),
            vec![parent],
        );
    }
}
