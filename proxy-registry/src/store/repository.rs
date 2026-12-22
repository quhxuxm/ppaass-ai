use async_trait::async_trait;

use crate::{
    AccessLogSettings, AccessRecord, AgentDeviceAuthorization, AgentDeviceAuthorizationClaim,
    AgentDeviceAuthorizationDecision, AgentDeviceAuthorizationFinalize,
    AgentDeviceAuthorizationPoll, AgentEventRecord, AgentWebSessionHandoffConsume,
    AgentWebSessionHandoffCreate, AuditEvent, AuditEventQuery, BootstrapOutcome,
    EncryptedPrivateKey, KeyEncryptionBinding, KeyGenerationRequest, KeyPairRotation,
    KeyRequestApproval, KeyRequestApprovalResult, KeyRequestRejection, LoginRecord, ManagedUser,
    ManagedUserUpdate, NewAccessRecord, NewAdminAccount, NewAgentDeviceAuthorization,
    NewAgentWebSessionHandoff, NewKeyGenerationRequest, NewManagedUser, NewProxyAddress,
    NewUserAccount, ProxyAddress, ProxyAddressUpdate, ProxyEntryRegistration, Result,
    UserAuthorizationSnapshotPage, UserAuthorizationSnapshotQuery, UserRecord, UserUpdate,
    WebAccount,
};

/// Registry 实例间共享的 Agent 失效通知日志。
///
/// 每个 Registry 实例维护自己的读取游标；读取事件不会全局消费或删除事件。
#[async_trait]
pub trait AgentEventRepository: Send + Sync {
    async fn latest_agent_event_revision(&self) -> Result<u64>;

    async fn list_agent_events_after(
        &self,
        revision: u64,
        limit: u32,
    ) -> Result<Vec<AgentEventRecord>>;

    async fn purge_agent_events_before(&self, before: i64) -> Result<u64>;
}

/// Registry 实例间共享的一次性 Agent 网页会话交接。
#[async_trait]
pub trait AgentWebSessionHandoffRepository: Send + Sync {
    async fn create_agent_web_session_handoff(
        &self,
        handoff: NewAgentWebSessionHandoff,
        now: i64,
        maximum_entries: u32,
        maximum_entries_per_account: u32,
    ) -> Result<AgentWebSessionHandoffCreate>;

    async fn consume_agent_web_session_handoff(
        &self,
        code_hash: &str,
        now: i64,
    ) -> Result<AgentWebSessionHandoffConsume>;
}

/// 管理员可见的操作审计查询接口。
#[async_trait]
pub trait AuditLogRepository: Send + Sync {
    /// 按时间倒序读取审计事件，支持稳定游标翻页及服务器端筛选。
    async fn list_audit_events(&self, query: AuditEventQuery) -> Result<Vec<AuditEvent>>;
}

/// 数据库无关的用户 CRUD 接口。
///
/// Proxy 认证与 Web API 只依赖该接口；SQLite、PostgreSQL 等后端由各自适配器实现。
#[async_trait]
pub trait UserRepository: Send + Sync {
    async fn get_user(&self, username: &str) -> Result<Option<UserRecord>>;

    async fn list_users(&self) -> Result<Vec<UserRecord>>;

    /// 在同一个数据库读快照中返回一页授权用户与对应的事件修订号。
    ///
    /// SQLite 实现使用单个只读事务；未来中央数据库适配器必须使用 repeatable-read
    /// 或更强隔离级别，保证同一页内 revision 与用户行来自同一个一致性快照。
    async fn read_authorization_snapshot_page(
        &self,
        query: UserAuthorizationSnapshotQuery,
    ) -> Result<UserAuthorizationSnapshotPage>;

    async fn create_user(
        &self,
        username: &str,
        public_key_pem: &str,
        expires_at: Option<i64>,
    ) -> Result<UserRecord>;

    async fn update_user(&self, username: &str, update: UserUpdate) -> Result<UserRecord>;

    async fn delete_user(&self, username: &str) -> Result<()>;
}

/// Web 账号、托管用户和私钥信封的数据库无关接口。
///
/// 接口只表达领域操作与原子性要求，不暴露 SQLite 的连接、事务或 SQL 类型。
#[async_trait]
pub trait AccountRepository: Send + Sync {
    /// 读取数据库绑定的主密钥校验值及任意一个可用于验证解密的私钥信封。
    async fn key_encryption_binding(&self) -> Result<KeyEncryptionBinding>;

    /// 仅在尚未绑定时写入主密钥校验值，并始终返回数据库中的实际值。
    async fn initialize_key_encryption_verifier(&self, verifier: &str) -> Result<String>;

    /// 当指定登录名不存在时原子创建 bootstrap 管理员。
    async fn bootstrap_admin_if_absent(&self, admin: NewAdminAccount) -> Result<BootstrapOutcome>;

    async fn get_account_by_login(&self, login_name: &str) -> Result<Option<WebAccount>>;

    async fn get_account_by_id(&self, account_id: &str) -> Result<Option<WebAccount>>;

    async fn get_account_by_external(
        &self,
        provider: &str,
        subject: &str,
    ) -> Result<Option<WebAccount>>;

    /// 登录校验专用查询；返回值含密码哈希，调用方不得记录。
    async fn get_login_record(&self, login_name: &str) -> Result<Option<LoginRecord>>;

    /// 以账号认证版本为 CAS 条件更新密码哈希，并递增认证版本。
    ///
    /// 调用方必须先校验当前密码；存储层只负责原子替换哈希，绝不接触明文密码。
    async fn update_password_hash(
        &self,
        account_id: &str,
        expected_auth_version: i64,
        password_hash: String,
    ) -> Result<WebAccount>;

    /// 同时列出有 Web 账号的托管用户与数据库中保留的历史 legacy 用户。
    async fn list_managed_users(&self) -> Result<Vec<ManagedUser>>;

    async fn get_managed_user(&self, account_id: &str) -> Result<Option<ManagedUser>>;

    async fn get_managed_user_by_username(&self, username: &str) -> Result<Option<ManagedUser>>;

    /// 原子创建账号、Proxy profile、私钥信封及可选外部身份。
    async fn create_managed_user(&self, user: NewManagedUser) -> Result<ManagedUser>;

    /// 原子创建尚未关联 Proxy profile 的启用普通账号及可选外部身份。
    async fn create_user_account(&self, account: NewUserAccount) -> Result<WebAccount>;

    /// 原子更新账号资料及其关联的 Proxy profile。
    async fn update_managed_user(
        &self,
        account_id: &str,
        update: ManagedUserUpdate,
    ) -> Result<ManagedUser>;

    /// 持久化用户自选的多个 Proxy Entry。存储层在同一事务中复核权限与分配关系，
    /// 防止管理员收回权限与 Agent 选择请求并发时越权。
    async fn select_proxy_addresses(
        &self,
        account_id: &str,
        proxy_address_ids: &[String],
        proxy_entry_source_ips: &std::collections::BTreeMap<String, String>,
        required_permission: &str,
    ) -> Result<ManagedUser>;

    async fn update_last_login(&self, account_id: &str, logged_in_at: i64) -> Result<()>;

    /// 读取加密后的私钥信封；明文解密由 Web 服务负责。
    async fn load_encrypted_private_key(
        &self,
        username: &str,
    ) -> Result<Option<EncryptedPrivateKey>>;

    /// 以 profile 的 `key_version` 为 CAS 条件原子轮换公钥和私钥信封。
    async fn rotate_keypair(&self, rotation: KeyPairRotation) -> Result<UserRecord>;

    /// 为启用的用户或管理员账号提交密钥申请；类型和期望版本由存储层按当前状态推导。
    async fn submit_key_generation_request(
        &self,
        request: NewKeyGenerationRequest,
    ) -> Result<KeyGenerationRequest>;

    /// 查询账号当前的待审批申请。
    async fn get_pending_key_generation_request(
        &self,
        account_id: &str,
    ) -> Result<Option<KeyGenerationRequest>>;

    /// 查询账号最近提交的一项申请，包含已批准和已拒绝结果。
    async fn get_latest_key_generation_request(
        &self,
        account_id: &str,
    ) -> Result<Option<KeyGenerationRequest>>;

    /// 按稳定申请 ID 查询任意状态的申请。
    async fn get_key_generation_request(
        &self,
        request_id: &str,
    ) -> Result<Option<KeyGenerationRequest>>;

    /// 按申请时间列出所有待审批申请。
    async fn list_pending_key_generation_requests(&self) -> Result<Vec<KeyGenerationRequest>>;

    /// 原子批准申请、写入新密钥材料、更新/创建 profile 并完成账号关联。
    async fn approve_key_generation_request(
        &self,
        approval: KeyRequestApproval,
    ) -> Result<KeyRequestApprovalResult>;

    /// 管理员拒绝一项仍处于 pending 的申请。
    async fn reject_key_generation_request(
        &self,
        rejection: KeyRequestRejection,
    ) -> Result<KeyGenerationRequest>;

    /// 仅当账号已经停用时，原子删除 Web 账号及其关联的 Proxy profile。
    async fn delete_managed_user(&self, account_id: &str) -> Result<()>;

    async fn active_admin_count(&self) -> Result<u64>;
}

/// 管理员维护的 Proxy 地址目录。
///
/// 接口只暴露稳定领域对象；具体数据库、SQL 和事务实现由适配器负责。
#[async_trait]
pub trait ProxyAddressRepository: Send + Sync {
    async fn list_proxy_addresses(&self) -> Result<Vec<ProxyAddress>>;

    async fn create_proxy_address(&self, address: NewProxyAddress) -> Result<ProxyAddress>;

    async fn update_proxy_address(
        &self,
        proxy_address_id: &str,
        update: ProxyAddressUpdate,
    ) -> Result<ProxyAddress>;

    async fn delete_proxy_address(&self, proxy_address_id: &str) -> Result<()>;
}

/// Proxy Entry 注册心跳与可分配地址目录的原子合并接口。
#[async_trait]
pub trait ProxyEntryRepository: Send + Sync {
    async fn register_proxy_entry(&self, registration: ProxyEntryRegistration) -> Result<()>;
}

/// Proxy 访问记录及其保留策略的数据库无关接口。
#[async_trait]
pub trait AccessLogRepository: Send + Sync {
    /// 原子记录一次已通过认证的 Proxy 访问。同一用户和目标地址只保留一行，
    /// 重复访问累加次数并刷新最近访问信息。
    async fn record_access(&self, record: NewAccessRecord) -> Result<()>;

    /// 查询用户自 `since`（含）起的最近访问，按时间倒序返回。
    async fn list_recent_access(
        &self,
        username: &str,
        since: i64,
        limit: u32,
    ) -> Result<Vec<AccessRecord>>;

    async fn get_access_log_settings(&self) -> Result<AccessLogSettings>;

    async fn set_access_log_retention_days(&self, retention_days: u16)
    -> Result<AccessLogSettings>;

    /// 删除早于 `before` 的记录并返回删除数量。
    async fn purge_access_records_before(&self, before: i64) -> Result<u64>;
}

/// Proxy Entry 远程上报访问记录时使用的批次幂等接口。
///
/// 批次登记与访问次数累加必须在同一事务中提交。调用方重试同一
/// `(entry_id, batch_id)` 时返回 `false`，且不得再次累加访问次数。
#[async_trait]
pub trait AccessBatchRepository: Send + Sync {
    async fn ingest_access_batch(
        &self,
        entry_id: &str,
        batch_id: &str,
        records: &[NewAccessRecord],
        received_at: i64,
    ) -> Result<bool>;

    async fn purge_access_batches_before(&self, before: i64) -> Result<u64>;
}

/// Agent 浏览器设备授权的数据库无关接口。
///
/// 原始设备码和用户短码永远不进入该接口；调用方只能传入带域分隔的摘要。
#[async_trait]
pub trait AgentDeviceAuthorizationRepository: Send + Sync {
    async fn create_agent_device_authorization(
        &self,
        authorization: NewAgentDeviceAuthorization,
    ) -> Result<()>;

    async fn get_agent_device_authorization_by_user_code(
        &self,
        user_code_hash: &str,
        now: i64,
    ) -> Result<Option<AgentDeviceAuthorization>>;

    async fn authorize_agent_device(
        &self,
        user_code_hash: &str,
        account_id: &str,
        account_auth_version: i64,
        now: i64,
    ) -> Result<AgentDeviceAuthorizationDecision>;

    async fn deny_agent_device(
        &self,
        user_code_hash: &str,
        account_id: &str,
        now: i64,
    ) -> Result<AgentDeviceAuthorizationDecision>;

    /// 查询设备授权状态；已消费的 challenge 不再返回账号快照。
    async fn poll_agent_device_authorization(
        &self,
        device_code_hash: &str,
        now: i64,
    ) -> Result<AgentDeviceAuthorizationPoll>;

    /// 在响应已成功构造后，以账号快照为 CAS 条件把 challenge 标记为已领取。
    ///
    /// 同一 device code 的后续重试返回 `AlreadyFinalized` 并必须被调用方拒绝。
    async fn finalize_agent_device_authorization(
        &self,
        claim: AgentDeviceAuthorizationClaim,
    ) -> Result<AgentDeviceAuthorizationFinalize>;
}
