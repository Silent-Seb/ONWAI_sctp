//! Stream selection for NGAP messages.
//!
//! TS 38.413 clause 5 distinguishes non-UE-associated from UE-associated signalling; TS 38.412 (**verify**: it is not in
//! the local spec folder) reserves stream 0 for the former and keeps a UE on one stream, chosen among the others, for
//! the latter. [`UeStreamMap`] implements that choice; it is pure logic.

use std::collections::HashMap;

use crate::consts::NON_UE_STREAM;

/// How UE-associated messages are spread over streams `1..streams`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "snake_case"))]
pub enum StreamPolicy {
    /// Hash the UE key onto a stream: stateless, the same key always gives the same stream.
    #[default]
    PerUeHash,
    /// First use of a key takes the next stream in turn and keeps it until [`UeStreamMap::forget`]: even spread. The map
    /// holds one entry per key until then, so call `forget` (`NgapAssociation::forget_ue`) when a UE context ends or the
    /// map grows without bound.
    RoundRobinPinned,
    /// Everything on stream 0 (for peers that negotiated one stream, or to debug).
    AllOnZero,
}

/// Which stream a message goes on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum StreamSelect {
    /// Non-UE-associated signalling: stream 0.
    NonUe,
    /// UE-associated signalling: the stream the policy keeps for this key (use the RAN-UE-NGAP-ID or AMF-UE-NGAP-ID,
    /// whichever you identify the UE with, consistently).
    Ue(u64),
    /// A specific stream. It must be below the association's negotiated **outbound** stream count (`PeerInfo::out_streams`),
    /// otherwise the send fails with `InvalidStream`. The stream a request arrived on is an *inbound* id: it is only a valid
    /// reply stream when the peer negotiated at least as many outbound streams as inbound ones.
    Explicit(u16),
}

/// Chooses streams for UE keys.
#[derive(Debug)]
pub struct UeStreamMap {
    policy: StreamPolicy,
    streams: u16,
    pinned: HashMap<u64, u16>,
    next: u16,
}

/// splitmix64: a fixed, well-mixed hash (std's hasher is randomised per process).
fn mix(x: u64) -> u64 {
    let mut z = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

impl UeStreamMap {
    /// For an association with `streams` outbound streams.
    pub fn new(policy: StreamPolicy, streams: u16) -> Self {
        Self {
            policy,
            streams,
            pinned: HashMap::new(),
            next: 0,
        }
    }

    /// The stream for a UE-associated message of `key`. Stream 0 only when the association has a single stream or
    /// the policy says so.
    pub fn stream_for(&mut self, key: u64) -> u16 {
        if self.streams <= 1 {
            return NON_UE_STREAM;
        }
        let ue_streams = self.streams - 1; // streams 1..streams
        match self.policy {
            StreamPolicy::AllOnZero => NON_UE_STREAM,
            StreamPolicy::PerUeHash => 1 + (mix(key) % u64::from(ue_streams)) as u16,
            StreamPolicy::RoundRobinPinned => {
                if let Some(s) = self.pinned.get(&key) {
                    return *s;
                }
                let s = 1 + self.next % ue_streams;
                self.next = (self.next + 1) % ue_streams;
                self.pinned.insert(key, s);
                s
            }
        }
    }

    /// Release a UE (its context is gone). Only `RoundRobinPinned` keeps state.
    pub fn forget(&mut self, key: u64) {
        self.pinned.remove(&key);
    }

    /// UEs currently pinned.
    pub fn pinned(&self) -> usize {
        self.pinned.len()
    }

    /// Resolve a [`StreamSelect`].
    pub fn resolve(&mut self, sel: StreamSelect) -> u16 {
        match sel {
            StreamSelect::NonUe => NON_UE_STREAM,
            StreamSelect::Ue(k) => self.stream_for(k),
            StreamSelect::Explicit(s) => s,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn per_ue_hash_uses_streams_one_up_and_is_stable() {
        let mut m = UeStreamMap::new(StreamPolicy::PerUeHash, 8);
        let mut seen = [0usize; 8];
        for k in 0..10_000u64 {
            let s = m.stream_for(k);
            assert!((1..8).contains(&s), "{s}");
            assert_eq!(s, m.stream_for(k), "same key, same stream");
            seen[s as usize] += 1;
        }
        assert_eq!(seen[0], 0);
        // roughly even: no stream gets less than half or more than double its share (10000 / 7)
        for n in &seen[1..] {
            assert!((700..2900).contains(n), "{seen:?}");
        }
        // independent of instance
        assert_eq!(
            UeStreamMap::new(StreamPolicy::PerUeHash, 8).stream_for(77),
            m.stream_for(77)
        );
    }

    #[test]
    fn round_robin_pins_until_forgotten() {
        let mut m = UeStreamMap::new(StreamPolicy::RoundRobinPinned, 4); // streams 1, 2, 3
        let a: Vec<u16> = (100..106).map(|k| m.stream_for(k)).collect();
        assert_eq!(a, vec![1, 2, 3, 1, 2, 3]);
        assert_eq!(m.stream_for(100), 1);
        assert_eq!(m.stream_for(103), 1);
        assert_eq!(m.pinned(), 6);
        m.forget(100);
        assert_eq!(m.pinned(), 5);
        assert_eq!(m.stream_for(200), 1, "next in turn after the wrap");
    }

    #[test]
    fn single_stream_and_all_on_zero() {
        for policy in [
            StreamPolicy::PerUeHash,
            StreamPolicy::RoundRobinPinned,
            StreamPolicy::AllOnZero,
        ] {
            assert_eq!(UeStreamMap::new(policy, 1).stream_for(5), 0);
            assert_eq!(UeStreamMap::new(policy, 0).stream_for(5), 0);
        }
        assert_eq!(
            UeStreamMap::new(StreamPolicy::AllOnZero, 8).stream_for(5),
            0
        );
        // two streams: stream 1 is the only UE stream
        assert_eq!(
            UeStreamMap::new(StreamPolicy::PerUeHash, 2).stream_for(123),
            1
        );
    }

    #[test]
    fn select_resolves() {
        let mut m = UeStreamMap::new(StreamPolicy::PerUeHash, 8);
        assert_eq!(m.resolve(StreamSelect::NonUe), 0);
        assert_eq!(m.resolve(StreamSelect::Explicit(5)), 5);
        let s = m.resolve(StreamSelect::Ue(9));
        assert!((1..8).contains(&s));
    }
}
