use super::*;

pub(super) async fn create_v16_proxy_source_ips(
    transaction: &mut Transaction<'_, Sqlite>,
) -> Result<()> {
    for statement in [
        "CREATE TABLE IF NOT EXISTS proxy_entry_source_ips (\
             proxy_address_id TEXT NOT NULL \
                 REFERENCES proxy_addresses(proxy_address_id) ON DELETE CASCADE,\
             source_ip TEXT NOT NULL,\
             ordinal INTEGER NOT NULL,\
             PRIMARY KEY (proxy_address_id, source_ip),\
             UNIQUE (proxy_address_id, ordinal)\
         )",
        "CREATE TABLE IF NOT EXISTS account_proxy_entry_source_selections (\
             account_id TEXT NOT NULL \
                 REFERENCES web_accounts(account_id) ON DELETE CASCADE,\
             proxy_address_id TEXT NOT NULL,\
             source_ip TEXT NOT NULL,\
             selected_at INTEGER NOT NULL,\
             PRIMARY KEY (account_id, proxy_address_id),\
             FOREIGN KEY (proxy_address_id, source_ip) \
                 REFERENCES proxy_entry_source_ips(proxy_address_id, source_ip) \
                 ON DELETE CASCADE\
         )",
        "CREATE INDEX IF NOT EXISTS idx_account_proxy_entry_source_selections_entry \
         ON account_proxy_entry_source_selections(proxy_address_id, source_ip)",
    ] {
        sqlx::query(statement).execute(&mut **transaction).await?;
    }
    Ok(())
}
