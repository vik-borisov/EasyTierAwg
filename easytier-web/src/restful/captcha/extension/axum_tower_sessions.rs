//! Axum & Tower_sessions 组合
//!
//! - Axum: [axum](https://docs.rs/axum)
//! - Tower Sessions: [axum](https://docs.rs/tower-sessions)

use super::AbstractCaptcha;
use super::CaptchaUtil;
use async_trait::async_trait;
use axum::response::Response;
use std::fmt::Debug;
use tower_sessions::Session;

use crate::db::Db;

const CAPTCHA_KEY: &str = "ez-captcha-id";

/// Axum & Tower_Sessions
#[async_trait]
pub trait CaptchaAxumTowerSessionExt {
    /// 错误类型
    type Error: Debug + Send + Sync + 'static;

    /// 将验证码图片写入响应，并将用户的验证码信息保存至Session中
    ///
    /// Write the Captcha Image into the response and save the Captcha information into the user's Session.
    async fn out(&mut self, session: &Session, db: &Db) -> Result<Response, Self::Error>;
}

/// Axum & Tower_Sessions - 静态方法
#[async_trait]
pub trait CaptchaAxumTowerSessionStaticExt {
    /// 验证验证码，返回的布尔值代表验证码是否正确
    ///
    /// Verify the Captcha code, and return whether user's code is correct.
    async fn ver(code: &str, session: &Session, db: &Db) -> bool {
        let Ok(Some(id)) = session.remove::<String>(CAPTCHA_KEY).await else {
            return false;
        };
        match db.consume_captcha(&id).await {
            Ok(Some(answer)) => answer.eq_ignore_ascii_case(code),
            Ok(None) => false,
            Err(error) => {
                tracing::error!("Failed to consume CAPTCHA: {error}");
                false
            }
        }
    }

    /// 清除Session中的验证码
    ///
    /// Clear the Captcha in the session.
    async fn clear(session: &Session, db: &Db) {
        match session.remove::<String>(CAPTCHA_KEY).await {
            Ok(Some(id)) => {
                if let Err(error) = db.consume_captcha(&id).await {
                    tracing::warn!("Failed to clear CAPTCHA: {error}");
                }
            }
            Err(error) => tracing::warn!("Failed to clear CAPTCHA session: {error}"),
            Ok(None) => {}
        }
    }
}

#[async_trait]
impl<T: AbstractCaptcha + Send> CaptchaAxumTowerSessionExt for CaptchaUtil<T> {
    type Error = anyhow::Error;

    async fn out(&mut self, session: &Session, db: &Db) -> Result<Response, Self::Error> {
        let mut data = vec![];
        self.captcha_instance.out(&mut data)?;

        CaptchaUtil::clear(session, db).await;
        let answer: String = self.captcha_instance.get_chars().iter().collect();
        let id = db.issue_captcha(&answer).await?;
        session.insert(CAPTCHA_KEY, id).await?;

        let resp = Response::builder()
            .header("Content-Type", self.captcha_instance.get_content_type())
            .header("Cache-Control", "no-store")
            .body(data.into())?;
        Ok(resp)
    }
}

#[async_trait]
impl CaptchaAxumTowerSessionStaticExt for CaptchaUtil {}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use tower_sessions_sqlx_store::SqliteStore;

    #[tokio::test]
    async fn captcha_is_consumed_on_both_success_and_failure() {
        let db = crate::db::Db::memory_db().await;
        let session = Session::new(None, Arc::new(SqliteStore::new(db.inner())), None);

        session
            .insert(CAPTCHA_KEY, db.issue_captcha("AbCd").await.unwrap())
            .await
            .unwrap();
        assert!(CaptchaUtil::ver("abcd", &session, &db).await);
        assert!(!CaptchaUtil::ver("abcd", &session, &db).await);

        session
            .insert(CAPTCHA_KEY, db.issue_captcha("AbCd").await.unwrap())
            .await
            .unwrap();
        assert!(!CaptchaUtil::ver("wrong", &session, &db).await);
        assert!(!CaptchaUtil::ver("abcd", &session, &db).await);
    }

    #[tokio::test]
    async fn independent_session_snapshots_can_consume_a_challenge_only_once() {
        let db = Db::memory_db().await;
        let store = Arc::new(SqliteStore::new(db.inner()));
        store.migrate().await.unwrap();
        let session = Session::new(None, store.clone(), None);
        let challenge_id = db.issue_captcha("AbCd").await.unwrap();
        session.insert(CAPTCHA_KEY, &challenge_id).await.unwrap();
        session.save().await.unwrap();

        let first = Session::new(session.id(), store.clone(), None);
        let second = Session::new(session.id(), store, None);
        // Force both request snapshots to load the same persisted challenge.
        assert_eq!(
            first.get::<String>(CAPTCHA_KEY).await.unwrap().as_ref(),
            Some(&challenge_id)
        );
        assert_eq!(
            second.get::<String>(CAPTCHA_KEY).await.unwrap().as_ref(),
            Some(&challenge_id)
        );
        let (first_result, second_result) = tokio::join!(
            CaptchaUtil::ver("abcd", &first, &db),
            CaptchaUtil::ver("abcd", &second, &db)
        );
        assert_eq!(usize::from(first_result) + usize::from(second_result), 1);
    }

    #[tokio::test]
    async fn expired_challenges_fail_and_issuance_cleans_expired_rows() {
        let db = Db::memory_db().await;
        let consumed = db.issue_captcha("first").await.unwrap();
        let expired = db.issue_captcha("second").await.unwrap();
        sqlx::query("UPDATE captcha_challenges SET expires_at = 0")
            .execute(&db.inner())
            .await
            .unwrap();
        assert!(db.consume_captcha(&consumed).await.unwrap().is_none());
        let fresh = db.issue_captcha("fresh").await.unwrap();
        assert!(db.consume_captcha(&expired).await.unwrap().is_none());
        assert_eq!(
            db.consume_captcha(&fresh).await.unwrap().as_deref(),
            Some("fresh")
        );
        let count: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM captcha_challenges")
            .fetch_one(&db.inner())
            .await
            .unwrap();
        assert_eq!(count.0, 0);
    }
}
