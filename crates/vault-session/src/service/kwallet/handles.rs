//! Open and close wallets. Bind every handle to the unique bus sender.

use super::{Answer, DEFAULT_WALLET, Handle, Job, Place, Service, Waiting, shortened};
use crate::fault::Fault;
use std::collections::BTreeSet;
use vaultd_proto::{
    Call, CollectionInfo, ConsentWhat, CreateCollection, Id, MAX_LABEL, MetadataMode, Reply,
};

/// Wallets one client may have open at a time.
const MAX_HANDLES: usize = 64;

impl Service {
    /// The wallets there are: the default collection under KWallet's name
    /// for it, the others under their labels.
    pub(super) fn wallets(&self) -> Result<Vec<String>, Fault> {
        let all = self.collections()?;
        let default = |info: &&CollectionInfo| info.aliases.iter().any(|a| a == "default");
        let mut names = Vec::new();
        if all.iter().any(|info| default(&info)) {
            names.push(DEFAULT_WALLET.to_owned());
        }
        for info in all.iter().filter(|info| !default(info)) {
            // Labels cannot be read while the store is locked.
            if let Some(label) = info.label.as_ref().filter(|label| !label.is_empty())
                && !names.contains(label)
            {
                names.push(label.clone());
            }
        }
        Ok(names)
    }

    /// The collection a wallet's name stands for, if there is one.
    pub(super) fn wallet(&self, name: &str) -> Result<Option<CollectionInfo>, Fault> {
        Ok(self.collections()?.into_iter().find(|info| {
            if name == DEFAULT_WALLET {
                info.aliases.iter().any(|a| a == "default")
            } else {
                info.label.as_deref() == Some(name)
            }
        }))
    }

    pub(super) fn transaction(&mut self) -> i32 {
        let state = self.kw();
        state.transactions = state.transactions.checked_add(1).unwrap_or(1);
        state.transactions
    }

    /// Opens a wallet for a client. On a locked store the user is asked
    /// to open it first, and the client hears nothing until that is
    /// decided: a wallet that needs its password is what KWallet's
    /// programs wait for.
    pub(super) fn open(&mut self, sender: &str, wallet: String, app: String, answer: Answer) {
        if wallet.is_empty() || wallet.len() > MAX_LABEL {
            return self.wallet_opened(sender, &answer, -1);
        }
        let locked = match self.collections() {
            // A store that was never set up has nothing to open.
            Ok(all) if !all.is_empty() => all.iter().any(|info| info.locked),
            _ => return self.wallet_opened(sender, &answer, -1),
        };
        if !locked {
            let handle = self.open_now(sender, &wallet, &app);
            return self.wallet_opened(sender, &answer, handle);
        }
        let job = Job::KWallet(Waiting::Open {
            answer: answer.clone(),
            wallet,
            app,
        });
        match self.enqueue("k", sender, ConsentWhat::Unlock, job) {
            Ok(name) => self.start(&name),
            Err(_) => self.wallet_opened(sender, &answer, -1),
        }
    }

    /// Hands out a handle for a wallet on an open store, making the
    /// collection if the name is new. `-1` when that cannot be done.
    pub(super) fn open_now(&mut self, sender: &str, wallet: &str, app: &str) -> i32 {
        if self
            .kw()
            .handles
            .values()
            .filter(|h| h.owner == sender)
            .count()
            >= MAX_HANDLES
        {
            return -1;
        }
        let info = match self.wallet(wallet) {
            Ok(Some(info)) => info,
            Err(_) => return -1,
            Ok(None) if wallet == DEFAULT_WALLET => return -1,
            Ok(None) => {
                let new = CreateCollection {
                    label: wallet.to_owned(),
                    metadata: MetadataMode::Private,
                    alias: None,
                };
                match self.ask(sender, Call::CreateCollection(new)) {
                    Ok(Reply::Collection(info)) => info,
                    _ => return -1,
                }
            }
        };
        if info.locked {
            return -1;
        }
        let state = self.kw();
        // A number nobody can guess is no protection, a handle only works
        // for the client that got it; it is what KWallet's daemon gives.
        let handle = loop {
            let mut bytes = [0u8; 4];
            vaultd_proto::random_bytes(&mut bytes);
            let handle = i32::from_ne_bytes(bytes) & i32::MAX;
            if !state.handles.contains_key(&handle) {
                break handle;
            }
        };
        state.handles.insert(
            handle,
            Handle {
                owner: sender.to_owned(),
                wallet: wallet.to_owned(),
                collection: info.id,
                app: shortened(app),
            },
        );
        self.kw_signal(None, "walletOpened", &(wallet,));
        handle
    }

    pub(super) fn wallet_opened(&self, sender: &str, answer: &Answer, handle: i32) {
        match answer {
            Answer::Call(msg) => self.reply(msg, &(handle,)),
            Answer::Signal(transaction) => {
                self.kw_signal(Some(sender), "walletAsyncOpened", &(*transaction, handle));
            }
        }
    }

    /// The wallet a handle stands for, if the caller is the client that
    /// was given it.
    pub(super) fn held(&mut self, sender: &str, handle: i32) -> Option<Place> {
        self.kw()
            .handles
            .get(&handle)
            .filter(|open| open.owner == sender)
            .map(|open| Place {
                handle,
                wallet: open.wallet.clone(),
                collection: open.collection,
                folder: String::new(),
            })
    }

    pub(super) fn handles_of(&mut self, sender: &str, which: impl Fn(&Handle) -> bool) -> Vec<i32> {
        self.kw()
            .handles
            .iter()
            .filter(|(_, open)| open.owner == sender && which(open))
            .map(|(handle, _)| *handle)
            .collect()
    }

    /// Closes handles and says so. `tell` is whether their owners are
    /// still there to be told.
    pub(super) fn drop_handles(&mut self, handles: Vec<i32>, tell: bool) {
        let state = self.kw();
        let gone: Vec<(i32, Handle)> = handles
            .into_iter()
            .filter_map(|handle| Some((handle, state.handles.remove(&handle)?)))
            .collect();
        if gone.is_empty() {
            return;
        }
        let mut wallets = BTreeSet::new();
        let mut apps = BTreeSet::new();
        for (_, closed) in &gone {
            let left = |same: &dyn Fn(&Handle) -> bool| state.handles.values().any(same);
            if !left(&|open| open.wallet == closed.wallet) {
                wallets.insert(closed.wallet.clone());
            }
            if !left(&|open| {
                open.wallet == closed.wallet && open.owner == closed.owner && open.app == closed.app
            }) {
                apps.insert((closed.wallet.clone(), closed.app.clone()));
            }
        }
        let none_left = state.handles.is_empty();
        if tell {
            for (handle, closed) in &gone {
                // Two signals of one name: the older one carries the
                // handle too.
                self.kw_signal(Some(&closed.owner), "walletClosed", &(*handle,));
                self.kw_signal(Some(&closed.owner), "walletClosedId", &(*handle,));
            }
        }
        for wallet in &wallets {
            self.kw_signal(None, "walletClosed", &(wallet.as_str(),));
        }
        for (wallet, app) in &apps {
            self.kw_signal(
                None,
                "applicationDisconnected",
                &(wallet.as_str(), app.as_str()),
            );
        }
        if none_left {
            self.kw_signal(None, "allWalletsClosed", &());
        }
    }

    /// `close` by name. A program closes its own handles on the wallet;
    /// the answer is whether anyone still has it open, as it is from
    /// KWallet's daemon.
    pub(super) fn close_wallet(&mut self, sender: &str, wallet: &str, force: bool) -> i32 {
        if force {
            let own = self.handles_of(sender, |open| open.wallet == wallet);
            self.drop_handles(own, true);
        }
        let in_use = self.kw().handles.values().any(|open| open.wallet == wallet);
        i32::from(in_use)
    }

    pub(super) fn close_handle(&mut self, sender: &str, handle: i32) -> i32 {
        if self.held(sender, handle).is_none() {
            return -1;
        }
        self.drop_handles(vec![handle], true);
        0
    }

    /// A client left the bus: its handles and its empty folders go.
    pub(in crate::service) fn kwallet_forget(&mut self, name: &str) {
        if self.kwallet.is_none() {
            return;
        }
        let own = self.handles_of(name, |_| true);
        self.drop_handles(own, false);
        self.kw().empty.remove(name);
    }

    /// The store locked: every wallet is closed for everyone, and clients
    /// open theirs again when they next want something.
    pub(in crate::service) fn kwallet_locked(&mut self) {
        if self.kwallet.is_none() {
            return;
        }
        let all = self.kw().handles.keys().copied().collect();
        self.drop_handles(all, true);
    }

    /// The collections there are changed.
    pub(in crate::service) fn kwallet_collections(&mut self, created: Option<&Id>) {
        if self.kwallet.is_none() {
            return;
        }
        if let Some(id) = created
            && let Ok(all) = self.collections()
            && let Some(label) = all
                .iter()
                .find(|info| info.id == *id)
                .and_then(|info| info.label.as_ref())
        {
            self.kw_signal(None, "walletCreated", &(label.as_str(),));
        }
        self.kw_signal(None, "walletListDirty", &());
    }
}
