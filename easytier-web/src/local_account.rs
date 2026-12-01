use std::io::{IsTerminal, Read};

use md5::{Digest, Md5};

use crate::{db::Db, restful::users::Backend};

fn password_credential(reader: impl Read) -> anyhow::Result<String> {
    let mut password = String::new();
    reader.take(1027).read_to_string(&mut password)?;
    if password.ends_with('\n') {
        password.pop();
        if password.ends_with('\r') {
            password.pop();
        }
    }
    anyhow::ensure!(password.len() <= 1024, "Password exceeds 1024 UTF-8 bytes");
    anyhow::ensure!(!password.is_empty(), "Password cannot be empty");
    anyhow::ensure!(
        !password.contains(['\n', '\r']),
        "Provide one password line"
    );
    // The existing browser API sends the lowercase MD5 of the UTF-8 password.
    Ok(format!("{:x}", Md5::digest(password.as_bytes())))
}

pub async fn reset_password_from_stdin(db_path: &str, username: &str) -> anyhow::Result<()> {
    let stdin = std::io::stdin();
    anyhow::ensure!(
        !stdin.is_terminal(),
        "Pipe the password from a hidden prompt or redirect stdin from a protected file"
    );
    let credential = password_credential(stdin.lock())?;
    let db = Db::new(db_path).await?;
    Backend::new(db)
        .reset_password_for_username(username, credential)
        .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::restful::users::Credentials;
    use axum_login::AuthnBackend;

    #[test]
    fn stdin_password_matches_browser_format_and_rejects_empty_or_multiple_lines() {
        assert_eq!(
            password_credential(&b"hello\n"[..]).unwrap(),
            "5d41402abc4b2a76b9719d911017c592"
        );
        assert_eq!(
            password_credential(&b"hello\r\n"[..]).unwrap(),
            "5d41402abc4b2a76b9719d911017c592"
        );
        assert!(password_credential(&b"\n"[..]).is_err());
        assert!(password_credential(&b"one\ntwo"[..]).is_err());
        assert!(password_credential(&vec![b'a'; 1025][..]).is_err());
        let mut maximum = vec![b'a'; 1024];
        maximum.extend_from_slice(b"\r\n");
        assert!(password_credential(&maximum[..]).is_ok());
    }

    #[tokio::test]
    async fn local_reset_enables_existing_account_and_invalidates_old_password() {
        let db = Db::memory_db().await;
        let backend = Backend::new(db.clone());
        let credential = password_credential(&b"operator password"[..]).unwrap();
        let credentials = Credentials {
            username: "admin".into(),
            password: credential.clone(),
        };
        assert!(
            backend
                .authenticate(credentials.clone())
                .await
                .unwrap()
                .is_none()
        );
        backend
            .reset_password_for_username("admin", credential)
            .await
            .unwrap();
        let before = backend
            .authenticate(credentials.clone())
            .await
            .unwrap()
            .unwrap();
        let replacement = password_credential(&b"replacement"[..]).unwrap();
        backend
            .reset_password_for_username("admin", replacement.clone())
            .await
            .unwrap();
        assert!(backend.authenticate(credentials).await.unwrap().is_none());
        let after = backend
            .authenticate(Credentials {
                username: "admin".into(),
                password: replacement,
            })
            .await
            .unwrap()
            .unwrap();
        assert_ne!(before.db_user.password, after.db_user.password);
        assert_eq!(before.db_user.id, after.db_user.id);
        assert!(
            backend
                .reset_password_for_username("missing", "unused".into())
                .await
                .is_err()
        );
        assert!(db.get_user_id("missing").await.unwrap().is_none());
    }
}
