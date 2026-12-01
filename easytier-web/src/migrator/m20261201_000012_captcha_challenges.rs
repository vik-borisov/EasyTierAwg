use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[derive(DeriveIden)]
enum CaptchaChallenges {
    Table,
    Id,
    Answer,
    ExpiresAt,
}

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .create_table(
                Table::create()
                    .table(CaptchaChallenges::Table)
                    .col(
                        ColumnDef::new(CaptchaChallenges::Id)
                            .string()
                            .not_null()
                            .primary_key(),
                    )
                    .col(
                        ColumnDef::new(CaptchaChallenges::Answer)
                            .string()
                            .not_null(),
                    )
                    .col(
                        ColumnDef::new(CaptchaChallenges::ExpiresAt)
                            .big_integer()
                            .not_null(),
                    )
                    .to_owned(),
            )
            .await?;
        manager
            .create_index(
                Index::create()
                    .name("idx_captcha_challenges_expires_at")
                    .table(CaptchaChallenges::Table)
                    .col(CaptchaChallenges::ExpiresAt)
                    .to_owned(),
            )
            .await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .drop_table(Table::drop().table(CaptchaChallenges::Table).to_owned())
            .await
    }
}
