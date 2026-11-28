//! The AMF side: accept NGAP associations from NG-RAN nodes.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use onwai_sctp::SctpListener;

use crate::association::{ActiveGuard, NgapAssociation, WeakAssociation};
use crate::config::{Cidr, NgapConfig};
use crate::error::NgapError;

/// Accepts NGAP associations, applying the peer allow-list and the association limit **before** the application sees
/// them (a refused peer gets an ABORT).
pub struct NgapServer {
    listener: SctpListener,
    cfg: NgapConfig,
    allow: Mutex<Vec<Cidr>>,
    active: Arc<AtomicUsize>,
    registry: Mutex<HashMap<i32, WeakAssociation>>,
}

impl std::fmt::Debug for NgapServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NgapServer")
            .field("active", &self.active.load(Ordering::SeqCst))
            .finish_non_exhaustive()
    }
}

impl NgapServer {
    /// Bind and listen on the configured local addresses (default `[::]:38412`). Needs a tokio runtime.
    pub fn bind(cfg: NgapConfig) -> Result<Self, NgapError> {
        cfg.validate()?;
        let listener = SctpListener::bind(&cfg.effective_sctp())?;
        Ok(Self {
            listener,
            allow: Mutex::new(cfg.peer_allow_list.clone()),
            cfg,
            active: Arc::new(AtomicUsize::new(0)),
            registry: Mutex::new(HashMap::new()),
        })
    }

    /// The addresses actually bound (with the real port when 0 was configured).
    pub fn local_addrs(&self) -> Result<Vec<SocketAddr>, NgapError> {
        Ok(self.listener.local_addrs()?)
    }

    /// Wait for the next admitted association.
    pub async fn accept(&self) -> Result<NgapAssociation, NgapError> {
        loop {
            let (sctp, info) = self.listener.accept().await?;
            let allowed = {
                let list = self.allow.lock().unwrap();
                list.is_empty() || list.iter().any(|net| net.contains(info.primary.ip()))
            };
            if !allowed {
                sctp.abort();
                continue;
            }
            let before = self.active.fetch_add(1, Ordering::SeqCst);
            if self.cfg.max_associations.is_some_and(|max| before >= max) {
                self.active.fetch_sub(1, Ordering::SeqCst);
                sctp.abort();
                continue;
            }
            let assoc = NgapAssociation::new(
                sctp,
                info,
                self.cfg.stream_policy,
                Some(ActiveGuard(self.active.clone())),
            );
            let mut reg = self.registry.lock().unwrap();
            // sweep dead entries only when they could outnumber the live ones, so accepting stays O(1) on average
            if reg.len() > 2 * self.active.load(Ordering::SeqCst) + 16 {
                reg.retain(|_, w| w.upgrade().is_some());
            }
            reg.insert(assoc.peer().assoc_id, assoc.downgrade());
            return Ok(assoc);
        }
    }

    /// Replace the peer allow-list (empty = everyone). Associations already accepted are not affected.
    pub fn set_allow_list(&self, nets: Vec<Cidr>) {
        *self.allow.lock().unwrap() = nets;
    }

    /// Associations currently held by the application.
    pub fn active_associations(&self) -> usize {
        self.active.load(Ordering::SeqCst)
    }

    /// The live associations.
    pub fn associations(&self) -> Vec<NgapAssociation> {
        self.registry
            .lock()
            .unwrap()
            .values()
            .filter_map(WeakAssociation::upgrade)
            .collect()
    }

    /// Start a graceful close of the association with this kernel id; `false` if it is gone. The application's own
    /// clones end the association when they are dropped.
    pub async fn close_association(&self, assoc_id: i32) -> Result<bool, NgapError> {
        let found = self
            .registry
            .lock()
            .unwrap()
            .get(&assoc_id)
            .and_then(WeakAssociation::upgrade);
        match found {
            Some(a) => {
                a.shutdown().await?;
                Ok(true)
            }
            None => Ok(false),
        }
    }
}
