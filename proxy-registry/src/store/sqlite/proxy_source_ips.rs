use super::*;
use std::collections::BTreeMap;

pub(super) async fn fetch_proxy_entry_source_ips(
    connection: &mut SqliteConnection,
    proxy_address_id: &str,
) -> Result<Vec<String>> {
    Ok(sqlx::query_scalar(
        "SELECT source_ip FROM proxy_entry_source_ips \
         WHERE proxy_address_id = ? ORDER BY ordinal",
    )
    .bind(proxy_address_id)
    .fetch_all(&mut *connection)
    .await?)
}

pub(super) async fn fetch_account_proxy_entry_source_ips(
    connection: &mut SqliteConnection,
    account_id: &str,
) -> Result<BTreeMap<String, Vec<String>>> {
    let rows = sqlx::query(
        "SELECT s.proxy_address_id, s.source_ip \
         FROM proxy_entry_source_ips s \
         INNER JOIN account_proxy_addresses a \
             ON a.proxy_address_id = s.proxy_address_id \
         WHERE a.account_id = ? \
         ORDER BY s.proxy_address_id COLLATE BINARY, s.ordinal",
    )
    .bind(account_id)
    .fetch_all(&mut *connection)
    .await?;
    let mut pools = BTreeMap::<String, Vec<String>>::new();
    for row in rows {
        pools
            .entry(row.try_get("proxy_address_id")?)
            .or_default()
            .push(row.try_get("source_ip")?);
    }
    Ok(pools)
}

pub(super) async fn fetch_account_selected_proxy_entry_source_ips(
    connection: &mut SqliteConnection,
    account_id: &str,
) -> Result<BTreeMap<String, String>> {
    let rows = sqlx::query(
        "SELECT proxy_address_id, source_ip \
         FROM account_proxy_entry_source_selections \
         WHERE account_id = ? ORDER BY proxy_address_id COLLATE BINARY",
    )
    .bind(account_id)
    .fetch_all(&mut *connection)
    .await?;
    let mut selections = BTreeMap::new();
    for row in rows {
        selections.insert(row.try_get("proxy_address_id")?, row.try_get("source_ip")?);
    }
    Ok(selections)
}

pub(super) async fn sync_proxy_entry_source_ips(
    transaction: &mut Transaction<'_, Sqlite>,
    proxy_address_id: &str,
    source_ips: &[String],
    timestamp: i64,
) -> Result<bool> {
    let current = fetch_proxy_entry_source_ips(&mut *transaction, proxy_address_id).await?;
    if current == source_ips {
        return Ok(false);
    }
    let retained_selections = if source_ips.is_empty() {
        Vec::new()
    } else {
        let mut query = QueryBuilder::<Sqlite>::new(
            "SELECT account_id, source_ip, selected_at \
             FROM account_proxy_entry_source_selections \
             WHERE proxy_address_id = ",
        );
        query.push_bind(proxy_address_id);
        query.push(" AND source_ip IN (");
        let mut separated = query.separated(", ");
        for source_ip in source_ips {
            separated.push_bind(source_ip);
        }
        separated.push_unseparated(")");
        query
            .build()
            .fetch_all(&mut **transaction)
            .await?
            .into_iter()
            .map(|row| {
                Ok((
                    row.try_get::<String, _>("account_id")?,
                    row.try_get::<String, _>("source_ip")?,
                    row.try_get::<i64, _>("selected_at")?,
                ))
            })
            .collect::<Result<Vec<_>>>()?
    };
    sqlx::query("DELETE FROM proxy_entry_source_ips WHERE proxy_address_id = ?")
        .bind(proxy_address_id)
        .execute(&mut **transaction)
        .await?;
    for (ordinal, source_ip) in source_ips.iter().enumerate() {
        sqlx::query(
            "INSERT INTO proxy_entry_source_ips \
             (proxy_address_id, source_ip, ordinal) VALUES (?, ?, ?)",
        )
        .bind(proxy_address_id)
        .bind(source_ip)
        .bind(i64::try_from(ordinal).unwrap_or(i64::MAX))
        .execute(&mut **transaction)
        .await?;
    }
    for (account_id, source_ip, selected_at) in retained_selections {
        sqlx::query(
            "INSERT INTO account_proxy_entry_source_selections \
             (account_id, proxy_address_id, source_ip, selected_at) VALUES (?, ?, ?, ?)",
        )
        .bind(account_id)
        .bind(proxy_address_id)
        .bind(source_ip)
        .bind(selected_at)
        .execute(&mut **transaction)
        .await?;
    }
    sqlx::query("UPDATE proxy_addresses SET updated_at = ? WHERE proxy_address_id = ?")
        .bind(timestamp)
        .bind(proxy_address_id)
        .execute(&mut **transaction)
        .await?;
    Ok(true)
}

pub(super) async fn replace_account_proxy_entry_source_ips(
    transaction: &mut Transaction<'_, Sqlite>,
    account_id: &str,
    selections: &BTreeMap<String, String>,
    timestamp: i64,
) -> Result<()> {
    sqlx::query("DELETE FROM account_proxy_entry_source_selections WHERE account_id = ?")
        .bind(account_id)
        .execute(&mut **transaction)
        .await?;
    for (proxy_address_id, source_ip) in selections {
        sqlx::query(
            "INSERT INTO account_proxy_entry_source_selections \
             (account_id, proxy_address_id, source_ip, selected_at) VALUES (?, ?, ?, ?)",
        )
        .bind(account_id)
        .bind(proxy_address_id)
        .bind(source_ip)
        .bind(timestamp)
        .execute(&mut **transaction)
        .await?;
    }
    Ok(())
}

pub(super) async fn prune_account_proxy_selections(
    transaction: &mut Transaction<'_, Sqlite>,
    account_id: &str,
) -> Result<()> {
    sqlx::query(
        "DELETE FROM account_proxy_entry_selections \
         WHERE account_id = ? AND NOT EXISTS (\
             SELECT 1 FROM account_proxy_addresses a \
             WHERE a.account_id = account_proxy_entry_selections.account_id \
               AND a.proxy_address_id = account_proxy_entry_selections.proxy_address_id\
         )",
    )
    .bind(account_id)
    .execute(&mut **transaction)
    .await?;
    sqlx::query(
        "DELETE FROM account_proxy_entry_source_selections \
         WHERE account_id = ? AND NOT EXISTS (\
             SELECT 1 FROM account_proxy_addresses a \
             WHERE a.account_id = account_proxy_entry_source_selections.account_id \
               AND a.proxy_address_id = account_proxy_entry_source_selections.proxy_address_id\
         )",
    )
    .bind(account_id)
    .execute(&mut **transaction)
    .await?;
    Ok(())
}

pub(super) async fn fetch_authorization_source_ips(
    connection: &mut SqliteConnection,
    users: &[UserRecord],
    entry_id: &str,
) -> Result<BTreeMap<String, Option<String>>> {
    let mut outbound_source_ips = BTreeMap::new();
    for user in users {
        let source_ip: Option<String> = sqlx::query_scalar(
            "SELECT COALESCE(\
                 (SELECT s.source_ip \
                  FROM web_accounts a \
                  INNER JOIN account_proxy_entry_source_selections s \
                      ON s.account_id = a.account_id \
                  INNER JOIN proxy_entry_source_ips p \
                      ON p.proxy_address_id = s.proxy_address_id \
                     AND p.source_ip = s.source_ip \
                  WHERE a.linked_username = ? \
                    AND s.proxy_address_id = pa.proxy_address_id),\
                 (SELECT p.source_ip FROM proxy_entry_source_ips p \
                  WHERE p.proxy_address_id = pa.proxy_address_id \
                  ORDER BY p.ordinal LIMIT 1)\
             ) \
             FROM proxy_addresses pa WHERE pa.entry_id = ?",
        )
        .bind(&user.username)
        .bind(entry_id)
        .fetch_optional(&mut *connection)
        .await?
        .flatten();
        outbound_source_ips.insert(user.username.clone(), source_ip);
    }
    Ok(outbound_source_ips)
}
