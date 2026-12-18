use std::{
    net::{IpAddr, SocketAddr},
    sync::{Arc, atomic::AtomicBool},
    time::Duration,
};

use alloy_primitives::{B256, U256};
use axum::{
    Extension,
    extract::{
        ConnectInfo, Path,
        ws::{Message, WebSocket, WebSocketUpgrade},
    },
    response::IntoResponse,
};
use helix_common::{
    GetHeaderTrace, RequestTimings,
    api::{
        HEADER_START_TIME_UNIX_MS, HEADER_TIMEOUT_MS,
        proposer_api::{GetExecutionPayloadBidParams, GetHeaderParams},
    },
    api_provider::{ApiProvider, header_u64},
    proposer_delegation::MergePolicy,
    utils::{extract_request_id, utcnow_ns},
};
use helix_types::{ForkName, Slot};
use http::HeaderMap;
use ssz::Encode;
use tokio::time::Instant;
use tracing::{Instrument, debug, error, info, trace, warn};

use super::{
    ProposerApi,
    error::ProposerApiError,
    get_header::ValidatedHeaderRequest,
    header_stream::{
        FRAME_HEADER_LEN, FRAME_KIND_BID, FRAME_KIND_ENTRIES, ProposerStream, SendResult,
        StreamSchedule, fork_byte,
    },
    proposer_block::merge_report,
    request_auth::{decode_request_auth, merge_policy, verify_request_auth},
};
use crate::{
    api::{Api, router::Terminating},
    spine::messages::GetHeaderServed,
};

const CLOSE_TIMEOUT: Duration = Duration::from_millis(100);

impl<A: Api> ProposerApi<A> {
    /// Gloas `getExecutionPayloadBid` as a websocket stream, scheduled as `header_stream`. With no
    /// body, the request auth comes in
    /// [`HEADER_REQUEST_AUTH`](helix_common::api::HEADER_REQUEST_AUTH).
    #[tracing::instrument(skip_all, err(level = tracing::Level::TRACE), fields(id =% extract_request_id(&headers), slot = params.slot, parent_hash =? params.parent_hash, parent_root =? params.parent_root))]
    pub async fn execution_payload_bid_stream(
        Extension(proposer_api): Extension<Arc<ProposerApi<A>>>,
        Extension(timings): Extension<RequestTimings>,
        Extension(Terminating(terminating)): Extension<Terminating>,
        ConnectInfo(peer): ConnectInfo<SocketAddr>,
        headers: HeaderMap,
        Path(params): Path<GetExecutionPayloadBidParams>,
        ws: WebSocketUpgrade,
    ) -> Result<impl IntoResponse, ProposerApiError> {
        trace!("starting call");

        if proposer_api.chain_info.fork_at_slot(params.slot.into()) != ForkName::Gloas {
            return Err(ProposerApiError::InvalidFork);
        }

        if header_u64(&headers, HEADER_START_TIME_UNIX_MS).is_none() ||
            header_u64(&headers, HEADER_TIMEOUT_MS).is_none()
        {
            return Err(ProposerApiError::MissingTimingHeaders);
        }

        let config = &proposer_api.relay_config.header_stream;
        let header_params = GetHeaderParams {
            slot: params.slot,
            parent_hash: params.parent_hash,
            pubkey: params.proposer_pubkey,
        };

        let (head_slot, duty) = proposer_api.curr_slot_info.slot_info();
        let ValidatedHeaderRequest {
            ms_into_slot,
            user_agent,
            is_mev_boost,
            timeout_ms,
            ip_addr,
            ..
        } = proposer_api.validate_header_request(
            head_slot,
            duty.as_ref(),
            &header_params,
            &headers,
            &terminating,
            true,
        )?;
        // Validation refuses a slot without a duty.
        let Some(duty) = duty else { return Err(ProposerApiError::ProposerNotRegistered) };
        let preferences = duty.entry.preferences;

        let expected = duty.entry.registration.message.pubkey;
        if params.proposer_pubkey != expected {
            return Err(ProposerApiError::UnexpectedProposerPubkey {
                expected,
                actual: params.proposer_pubkey,
            });
        }

        proposer_api
            .api_provider
            .admit_header_stream(&header_params, &headers, &preferences, config)
            .map_err(|reason| {
                warn!(slot = params.slot, proposer = %params.proposer_pubkey, reason, "refusing bid stream");
                ProposerApiError::StreamNotAdmitted
            })?;

        let Some(timeout_ms) = timeout_ms else {
            return Err(ProposerApiError::MissingTimingHeaders)
        };

        let auth = decode_request_auth(&headers)?;
        if auth.message.slot != params.slot {
            return Err(ProposerApiError::RequestAuthSlotMismatch {
                auth_slot: auth.message.slot,
                request_slot: params.slot,
            });
        }
        // Last, so a request the checks above refuse never costs a BLS verify
        let (delegate, auth_params) = verify_request_auth(
            &auth,
            &proposer_api.relay_config.request_auth_data,
            proposer_api.chain_info.request_auth_domain,
            || {
                proposer_api
                    .local_cache
                    .proposer_key(Slot::new(params.slot), &params.proposer_pubkey)
            },
        )?;
        let trace = GetHeaderTrace {
            receive: timings.on_receive_ns,
            validation_complete: utcnow_ns(),
            ..Default::default()
        };

        let now = Instant::now();
        let schedule = StreamSchedule::new(now, &headers, timeout_ms, ms_into_slot, config);

        let (auth_slot, auth_data_len, auth_data) = super::auth_summary(&auth);
        info!(
            ms_into_slot,
            is_mev_boost,
            timeout_ms,
            handshake_ms = schedule.handshake_ms,
            auth_slot,
            auth_data_len,
            %auth_data,
            delegated = delegate.is_some(),
            auth_params,
            proposer_pubkey = ?params.proposer_pubkey,
            start_in_ms = (schedule.start - now).as_millis(),
            window_ms = (schedule.end - schedule.start).as_millis(),
            "accepting bid stream"
        );

        let stream = ExecutionPayloadBidStream {
            api: proposer_api,
            terminating,
            params,
            merge_policy: merge_policy(auth_params),
            is_mev_boost,
            user_agent,
            ip_addr,
            peer,
            trace,
            schedule,
        };

        Ok(ws
            .on_failed_upgrade(|error| warn!(%error, "bid stream upgrade failed"))
            .on_upgrade(move |socket| stream.run(socket).in_current_span()))
    }
}

/// Per-connection state, moved into the task that owns the upgraded socket.
struct ExecutionPayloadBidStream<A: Api> {
    api: Arc<ProposerApi<A>>,
    terminating: Arc<AtomicBool>,
    params: GetExecutionPayloadBidParams,
    /// The `merge` policy the stream's own auth names, a floor under the slot's stored one
    merge_policy: Option<MergePolicy>,
    is_mev_boost: bool,
    user_agent: Option<String>,
    ip_addr: Option<IpAddr>,
    peer: SocketAddr,
    trace: GetHeaderTrace,
    schedule: StreamSchedule,
}

impl<A: Api> ExecutionPayloadBidStream<A> {
    async fn run(self, mut socket: WebSocket) {
        let (delivered, hit_deadline) =
            self.schedule.run(&mut socket, &self.terminating, &self).await;
        // A client cannot tell a dropped socket from a failed stream. Bounded, so a peer that
        // stopped reading cannot hold the task
        let _ = tokio::time::timeout(CLOSE_TIMEOUT, socket.send(Message::Close(None))).await;

        info!(delivered, hit_deadline, "bid stream closed");
    }
}

impl<A: Api> ProposerStream for ExecutionPayloadBidStream<A> {
    async fn send_bid(
        &self,
        socket: &mut WebSocket,
        last_sent: &mut Option<(B256, U256)>,
    ) -> SendResult {
        let Ok(rx) = self.api.auctioneer_handle.get_execution_payload_bid(self.params, *last_sent)
        else {
            error!("failed to send get_execution_payload_bid to auctioneer");
            return SendResult::Skipped;
        };

        let bid = match rx.await {
            Ok(Ok(bid)) => bid,
            Ok(Err(ProposerApiError::BidUnchanged)) => return SendResult::Skipped,
            Ok(Err(err)) => {
                trace!(%err, "no bid to stream");
                return SendResult::Skipped;
            }
            Err(err) => {
                warn!(%err, "failed to get execution payload bid from auctioneer");
                return SendResult::Skipped;
            }
        };

        let mut trace = self.trace;
        trace.best_bid_fetched = utcnow_ns();

        let block_hash = bid.trace.block_hash;
        let value = bid.trace.value;
        // Set before the merge check, so a refused bid is checked once, not on every tick
        *last_sent = Some((block_hash, value));

        let report = merge_report(
            &self.api.local_cache.proposer_delegations,
            self.params.slot,
            &self.params.proposer_pubkey,
            self.merge_policy,
            &bid,
        );
        if report.as_ref().is_some_and(|report| !report.servable()) {
            return SendResult::Skipped;
        }
        if let Some(report) = report {
            let relay = &self.api.signing_context.keypair;
            let entries =
                report.sign(self.params.slot, &self.params.proposer_pubkey, block_hash, relay);
            let mut frame = vec![FRAME_KIND_ENTRIES, fork_byte(ForkName::Gloas)];
            frame.extend(entries.as_ssz_bytes());
            if let Err(err) = socket.send(Message::binary(frame)).await {
                debug!(%err, "failed to send bid entries");
                return SendResult::Closed;
            }
        }

        let mut frame = Vec::with_capacity(FRAME_HEADER_LEN + bid.signed_bid.len());
        frame.extend_from_slice(&[FRAME_KIND_BID, fork_byte(ForkName::Gloas)]);
        frame.extend_from_slice(&bid.signed_bid);
        if let Err(err) = socket.send(Message::binary(frame)).await {
            debug!(%err, "failed to send bid");
            return SendResult::Closed;
        }

        info!(%block_hash, ?value, "streamed bid");

        let served = GetHeaderServed {
            slot: self.params.slot,
            receive_ns: trace.receive,
            best_bid_fetched_ns: trace.best_bid_fetched,
            block_hash,
            value,
            builder_pubkey: bid.trace.builder_pubkey,
            proposer_ip: GetHeaderServed::ip_octets(self.ip_addr),
            is_mev_boost: self.is_mev_boost,
            streamed: true,
            proposer_pubkey: self.params.proposer_pubkey,
            _pad: [0; 6],
        };
        self.api.api_provider.on_header_served(served, self.peer, &self.api.header_served);

        self.api.db.save_get_header_call(
            GetHeaderParams {
                slot: self.params.slot,
                parent_hash: self.params.parent_hash,
                pubkey: self.params.proposer_pubkey,
            },
            block_hash,
            value,
            trace,
            self.is_mev_boost,
            self.user_agent.clone(),
            bid.trace.builder_pubkey,
            bid.trace.proposer_fee_recipient,
            bid.block_number,
            bid.extra_data,
        );

        SendResult::Bid
    }
}

#[cfg(test)]
mod tests {
    use base64::{Engine, engine::general_purpose::STANDARD};
    use helix_common::api::HEADER_REQUEST_AUTH;
    use helix_types::{
        BlsSignatureBytes, BuilderRequestAuth, RequestAuthData, SignedBuilderRequestAuth,
    };
    use http::HeaderValue;
    use ssz::Encode;

    use super::*;
    use crate::api::proposer::request_auth::MAX_REQUEST_AUTH_HEADER_LEN;

    fn headers(auth: Option<&str>) -> HeaderMap {
        let mut headers = HeaderMap::new();
        if let Some(auth) = auth {
            headers.insert(HEADER_REQUEST_AUTH, HeaderValue::from_str(auth).unwrap());
        }
        headers
    }

    /// The largest auth there is, which must fit under the length cap
    fn largest_auth() -> SignedBuilderRequestAuth {
        SignedBuilderRequestAuth {
            message: BuilderRequestAuth { data: RequestAuthData(vec![0xfb; 4096].into()), slot: 7 },
            signature: BlsSignatureBytes::default(),
        }
    }

    #[test]
    fn decodes_the_largest_auth_from_standard_padded_base64() {
        let auth = largest_auth();
        let encoded = STANDARD.encode(auth.as_ssz_bytes());
        assert!(encoded.contains('+') && encoded.contains('/') && encoded.ends_with('='));

        assert_eq!(decode_request_auth(&headers(Some(&encoded))).unwrap(), auth);
    }

    #[test]
    fn refuses_a_malformed_auth_header() {
        let unpadded =
            STANDARD.encode(largest_auth().as_ssz_bytes()).trim_end_matches('=').to_owned();
        let too_long = "A".repeat(MAX_REQUEST_AUTH_HEADER_LEN + 4);
        let not_ssz = STANDARD.encode([1u8, 2, 3]);

        for (auth, expected) in [
            (None, "is missing"),
            (Some(too_long.as_str()), "is too long"),
            (Some("not*base64"), "is not base64"),
            (Some(unpadded.as_str()), "is not base64"),
        ] {
            let err = decode_request_auth(&headers(auth)).unwrap_err();
            assert!(
                matches!(err, ProposerApiError::InvalidRequestAuthHeader(reason) if reason == expected),
                "{auth:?}: expected {expected:?}, got {err}"
            );
        }
        let err = decode_request_auth(&headers(Some(&not_ssz))).unwrap_err();
        assert!(matches!(err, ProposerApiError::SszDecodeError(_)), "{err}");
    }
}
