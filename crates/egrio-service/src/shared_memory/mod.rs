mod abi;
mod ring;

pub use abi::{
    ChannelHeader, ChannelLayout, LayoutError, PacketDescriptor, RingConsumerLine, RingControl,
    RingProducerLine, RingWaitLine, CACHE_LINE_BYTES, CHANNEL_ABI_MAJOR, CHANNEL_ABI_MINOR,
    CHANNEL_MAGIC, DESCRIPTOR_COUNT, MAX_PACKET_BYTES, PAYLOAD_ARENA_BYTES,
};
pub use ring::{ChannelBinding, RingConsumer, RingError, RingPeek, RingPop, RingProducer};
