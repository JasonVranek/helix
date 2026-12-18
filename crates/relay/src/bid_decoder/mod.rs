pub use tile::{DecoderTile, Lane};

use crate::auctioneer::SubmissionData;

mod proposer_block;
mod tile;

pub struct SubmissionDataWithSpan {
    pub submission_data: SubmissionData,
    pub span: tracing::Span,
}
