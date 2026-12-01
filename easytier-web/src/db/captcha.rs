use super::Db;

const CAPTCHA_LIFETIME_SECONDS: i64 = 300;

impl Db {
    pub async fn issue_captcha(&self, answer: &str) -> Result<String, sqlx::Error> {
        let now = chrono::Utc::now().timestamp();
        let id = uuid::Uuid::new_v4().to_string();
        let mut transaction = self.inner().begin().await?;
        sqlx::query("DELETE FROM captcha_challenges WHERE expires_at <= ?")
            .bind(now)
            .execute(&mut *transaction)
            .await?;
        sqlx::query("INSERT INTO captcha_challenges (id, answer, expires_at) VALUES (?, ?, ?)")
            .bind(&id)
            .bind(answer)
            .bind(now + CAPTCHA_LIFETIME_SECONDS)
            .execute(&mut *transaction)
            .await?;
        transaction.commit().await?;
        Ok(id)
    }

    pub async fn consume_captcha(&self, id: &str) -> Result<Option<String>, sqlx::Error> {
        // DELETE RETURNING serializes consumption in SQLite, including across
        // independent request snapshots and server processes sharing the DB.
        let challenge: Option<(String, i64)> = sqlx::query_as(
            "DELETE FROM captcha_challenges WHERE id = ? RETURNING answer, expires_at",
        )
        .bind(id)
        .fetch_optional(&self.inner())
        .await?;
        Ok(challenge
            .filter(|(_, expires_at)| *expires_at > chrono::Utc::now().timestamp())
            .map(|(answer, _)| answer))
    }
}
