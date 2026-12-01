use sea_orm_migration::prelude::*;

use super::m20241029_000001_init::Users;

#[derive(DeriveMigrationName)]
pub struct Migration;

const FACTORY_PASSWORDS: [(&str, &str); 2] = [
    (
        "user",
        "$argon2i$v=19$m=16,t=2,p=1$aGVyRDBrcnRycnlaMDhkbw$449SEcv/qXf+0fnI9+fYVQ",
    ),
    (
        "admin",
        "$argon2i$v=19$m=16,t=2,p=1$bW5idXl0cmY$61n+JxL4r3dwLPAEDlDdtg",
    ),
];

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        for (username, password) in FACTORY_PASSWORDS {
            manager
                .exec_stmt(
                    Query::update()
                        .table(Users::Table)
                        .value(Users::Password, "!factory-password-disabled")
                        .and_where(Expr::col(Users::Username).eq(username))
                        .and_where(Expr::col(Users::Password).eq(password))
                        .to_owned(),
                )
                .await?;
        }
        Ok(())
    }

    async fn down(&self, _manager: &SchemaManager) -> Result<(), DbErr> {
        // A rollback must never restore publicly known passwords.
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        db::{Db, entity::users},
        restful::users::{Backend, Credentials},
    };
    use axum_login::AuthnBackend;
    use sea_orm::{ColumnTrait, EntityTrait, QueryFilter};

    #[tokio::test]
    async fn fresh_accounts_have_disabled_passwords() {
        let db = Db::memory_db().await;
        for (username, _) in FACTORY_PASSWORDS {
            let user = users::Entity::find()
                .filter(users::Column::Username.eq(username))
                .one(db.orm_db())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(user.password, "!factory-password-disabled");
        }
    }

    #[tokio::test]
    async fn upgrade_disables_both_unchanged_factory_accounts() {
        let db = Db::memory_db().await;
        for (username, password) in FACTORY_PASSWORDS {
            users::Entity::update_many()
                .col_expr(users::Column::Password, Expr::value(password))
                .filter(users::Column::Username.eq(username))
                .exec(db.orm_db())
                .await
                .unwrap();
        }
        Migration
            .up(&SchemaManager::new(db.orm_db()))
            .await
            .unwrap();
        for (username, _) in FACTORY_PASSWORDS {
            let user = users::Entity::find()
                .filter(users::Column::Username.eq(username))
                .one(db.orm_db())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(user.password, "!factory-password-disabled");
        }
    }

    #[tokio::test]
    async fn upgrade_disables_only_unchanged_factory_passwords() {
        let db = Db::memory_db().await;
        for (username, password) in FACTORY_PASSWORDS {
            users::Entity::update_many()
                .col_expr(users::Column::Password, Expr::value(password))
                .filter(users::Column::Username.eq(username))
                .exec(db.orm_db())
                .await
                .unwrap();
        }
        let backend = Backend::new(db.clone());
        backend
            .reset_password_for_username("user", "changed-credential".into())
            .await
            .unwrap();
        let before = users::Entity::find()
            .filter(users::Column::Username.eq("user"))
            .one(db.orm_db())
            .await
            .unwrap()
            .unwrap();
        Migration
            .up(&SchemaManager::new(db.orm_db()))
            .await
            .unwrap();
        Migration
            .up(&SchemaManager::new(db.orm_db()))
            .await
            .unwrap();
        let admin = users::Entity::find()
            .filter(users::Column::Username.eq("admin"))
            .one(db.orm_db())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(admin.password, "!factory-password-disabled");
        let after = users::Entity::find_by_id(before.id)
            .one(db.orm_db())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(before.password, after.password);
        assert!(
            backend
                .authenticate(Credentials {
                    username: "user".into(),
                    password: "changed-credential".into()
                })
                .await
                .unwrap()
                .is_some()
        );
    }
}
