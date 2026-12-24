#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// The hub could not be reached; nothing was lost, try again.
    #[error("network: {0}")]
    Network(String),
    /// The hub refused this device's time though corrected by the hub's (spec 4.1), or the phone cannot reach the
    /// hub for its date (TLS): the user should check the phone's date and time. Nothing was lost, try again.
    #[error("the phone's clock is off")]
    Clock,
    /// The hub refused with this status.
    #[error("refused: {0}")]
    Refused(u16),
    /// Too many requests from this address (`429 ip`, or one outside OHTTP): nothing goes for that many ms, nothing was
    /// lost. To an app what `Refused(429)` is.
    #[error("refused: 429")]
    Limited(u64),
    /// The hub has as many inbox requests of this device under way as it takes at once (`429` that names no limit): only
    /// the inbox waits a moment. To an app what `Refused(429)` is.
    #[error("refused: 429")]
    InboxBusy,
    /// No account of this app has this handle.
    #[error("no such account")]
    NoSuchAccount,
    #[error("blocked")]
    Blocked,
    /// A Yo to a group with no other member left: nobody to send it to (leave it instead).
    #[error("the group is empty")]
    GroupEmpty,
    /// The upload this content shares with other chats is closed (`shared_media`): it may be gone before this one fetches
    /// it. Nothing was queued: upload the media for this chat, then send that.
    #[error("the shared upload is closed")]
    MediaClosed,
    /// More members than the hub's groups may have (`Client::set_group_size`): that many at most.
    #[error("a group has {0} members at most")]
    GroupFull(usize),
    /// The contact's app is too old for sessions: the message waits until it is updated (spec 3.1).
    #[error("the contact must update Yo")]
    Outdated,
    /// The contact was verified and its account key changed: confirm the new key first (spec 2.3).
    #[error("identity not confirmed")]
    Unconfirmed,
    /// A registration past the account's devices (a hub that adds devices, `409 device_limit`): these are its
    /// devices; the owner chooses one to go (`replace_on_register`) and the registration is finished again.
    #[error("the account has the most devices")]
    DeviceLimit(Vec<oyip::net::api::OwnDevice>),
    /// This device was replaced by another registration of the account.
    #[error("this device was replaced")]
    Replaced,
    /// Something the peer or the hub sent breaks the protocol.
    #[error("protocol: {0}")]
    Protocol(&'static str),
    /// libsignal refused: the message does not fit the session, or a bundle is bad.
    #[error("session: {0}")]
    Session(String),
    /// The stored state cannot be opened with this key, or is damaged.
    #[error("state")]
    State,
    /// The state could not be saved (`Store::save`): nothing that needed it left (spec 3.2).
    #[error("save: {0}")]
    Save(String),
    #[error("internal: {0}")]
    Internal(&'static str),
}

pub type Result<T> = std::result::Result<T, Error>;

impl From<oyip::Error> for Error {
    fn from(_: oyip::Error) -> Self {
        Error::Protocol("format")
    }
}
