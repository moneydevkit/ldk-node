// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

use std::collections::HashSet;
use std::ops::Deref;
use std::sync::{Arc, RwLock};

use bitcoin::secp256k1::PublicKey;
use lightning::ln::peer_handler::CustomMessageHandler;
use lightning::ln::wire::CustomMessageReader;
use lightning::util::logger::Logger;
use lightning::util::ser::LengthLimitedRead;
use lightning_liquidity::lsps0::ser::RawLSPSMessage;
use lightning_types::features::{InitFeatures, NodeFeatures};

use crate::liquidity::LiquiditySource;

/// Peers allowed to connect. `None` allows every peer. Shared with [`crate::Node`] so it can be
/// changed at runtime.
pub(crate) type PeerAllowlist = Arc<RwLock<Option<HashSet<PublicKey>>>>;

pub(crate) enum NodeCustomMessageHandler<L: Deref + Clone>
where
	L::Target: Logger,
{
	Ignoring { peer_allowlist: PeerAllowlist },
	Liquidity { liquidity_source: Arc<LiquiditySource<L>>, peer_allowlist: PeerAllowlist },
}

impl<L: Deref + Clone> NodeCustomMessageHandler<L>
where
	L::Target: Logger,
{
	pub(crate) fn new_liquidity(
		liquidity_source: Arc<LiquiditySource<L>>, peer_allowlist: PeerAllowlist,
	) -> Self {
		Self::Liquidity { liquidity_source, peer_allowlist }
	}

	pub(crate) fn new_ignoring(peer_allowlist: PeerAllowlist) -> Self {
		Self::Ignoring { peer_allowlist }
	}

	/// `None` allows every peer. `Some(list)` allows only the peers in `list`.
	fn peer_allowed(&self, node_id: &PublicKey) -> bool {
		let (Self::Ignoring { peer_allowlist } | Self::Liquidity { peer_allowlist, .. }) = self;
		peer_allowlist.read().unwrap().as_ref().map_or(true, |list| list.contains(node_id))
	}
}

impl<L: Deref + Clone> CustomMessageReader for NodeCustomMessageHandler<L>
where
	L::Target: Logger,
{
	type CustomMessage = RawLSPSMessage;

	fn read<RD: LengthLimitedRead>(
		&self, message_type: u16, buffer: &mut RD,
	) -> Result<Option<Self::CustomMessage>, lightning::ln::msgs::DecodeError> {
		match self {
			Self::Ignoring { .. } => Ok(None),
			Self::Liquidity { liquidity_source, .. } => {
				liquidity_source.liquidity_manager().read(message_type, buffer)
			},
		}
	}
}

impl<L: Deref + Clone> CustomMessageHandler for NodeCustomMessageHandler<L>
where
	L::Target: Logger,
{
	fn handle_custom_message(
		&self, msg: Self::CustomMessage, sender_node_id: PublicKey,
	) -> Result<(), lightning::ln::msgs::LightningError> {
		match self {
			Self::Ignoring { .. } => Ok(()), // Should be unreachable!() as the reader will return `None`
			Self::Liquidity { liquidity_source, .. } => {
				liquidity_source.liquidity_manager().handle_custom_message(msg, sender_node_id)
			},
		}
	}

	fn get_and_clear_pending_msg(&self) -> Vec<(PublicKey, Self::CustomMessage)> {
		match self {
			Self::Ignoring { .. } => Vec::new(),
			Self::Liquidity { liquidity_source, .. } => {
				liquidity_source.liquidity_manager().get_and_clear_pending_msg()
			},
		}
	}

	fn provided_node_features(&self) -> NodeFeatures {
		match self {
			Self::Ignoring { .. } => NodeFeatures::empty(),
			Self::Liquidity { liquidity_source, .. } => {
				liquidity_source.liquidity_manager().provided_node_features()
			},
		}
	}

	fn provided_init_features(&self, their_node_id: PublicKey) -> InitFeatures {
		match self {
			Self::Ignoring { .. } => InitFeatures::empty(),
			Self::Liquidity { liquidity_source, .. } => {
				liquidity_source.liquidity_manager().provided_init_features(their_node_id)
			},
		}
	}

	fn peer_connected(
		&self, their_node_id: PublicKey, msg: &lightning::ln::msgs::Init, inbound: bool,
	) -> Result<(), ()> {
		// Returning `Err` makes the `PeerManager` drop the connection.
		if !self.peer_allowed(&their_node_id) {
			return Err(());
		}
		match self {
			Self::Ignoring { .. } => Ok(()),
			Self::Liquidity { liquidity_source, .. } => {
				liquidity_source.liquidity_manager().peer_connected(their_node_id, msg, inbound)
			},
		}
	}

	fn peer_disconnected(&self, their_node_id: PublicKey) {
		match self {
			Self::Ignoring { .. } => {},
			Self::Liquidity { liquidity_source, .. } => {
				liquidity_source.liquidity_manager().peer_disconnected(their_node_id)
			},
		}
	}
}
