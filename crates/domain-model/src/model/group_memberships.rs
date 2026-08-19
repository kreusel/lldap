//! `SeaORM` Entity.
//!
//! Nested group membership: a `child_group_id` group is a member of a `parent_group_id`
//! group, mirroring the user-in-group `memberships` table. Cycle prevention is enforced
//! by the backend handler at write time, not by this entity.

use sea_orm::entity::prelude::*;
use serde::{Deserialize, Serialize};

use lldap_domain::types::GroupId;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel, Eq, Serialize, Deserialize)]
#[sea_orm(table_name = "group_memberships")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub child_group_id: GroupId,
    #[sea_orm(primary_key, auto_increment = false)]
    pub parent_group_id: GroupId,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {
    #[sea_orm(
        belongs_to = "super::groups::Entity",
        from = "Column::ChildGroupId",
        to = "super::groups::Column::GroupId",
        on_update = "Cascade",
        on_delete = "Cascade"
    )]
    ChildGroup,
    #[sea_orm(
        belongs_to = "super::groups::Entity",
        from = "Column::ParentGroupId",
        to = "super::groups::Column::GroupId",
        on_update = "Cascade",
        on_delete = "Cascade"
    )]
    ParentGroup,
}

impl ActiveModelBehavior for ActiveModel {}
