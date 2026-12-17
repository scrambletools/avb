//! Video streams as IEEE 1722.1-2021 describes them: VIDEO_UNITs (7.2.4), each stream's port on the
//! unit its model names, a VIDEO_CLUSTER (7.2.17) per codec the stream carries, and a VIDEO_MAP (7.2.20),
//! or GET_VIDEO_MAP (7.4.47) where a stream carries more than one codec.

use alloc::vec::Vec;

use crate::descriptor::DescriptorType;
use crate::stream_format::{Cvf, FormatKind, StreamFormat};

const NO_STRING: u16 = 0xffff;

/// The VIDEO_UNIT's octets (Table 7-6).
const UNIT_LENGTH: usize = 136;

/// Where a VIDEO_CLUSTER's lists start (Table 7-29).
const CLUSTER_LISTS: u16 = 133;

/// The common format specific value with `cp` NONE (7.3.8.1).
const NO_CONTENT_PROTECTION: u32 = 0;

/// Square pixels, 1:1 (7.3.9).
pub const SQUARE_PIXELS: u16 = 0x0101;

/// Color spaces (Table 7-139): 4:2:0 in three planes, full range and video range.
pub const YUV420_TRI_FULL: u16 = 0x0102;
pub const YUV420_TRI_VIDEO: u16 = 0x0103;
/// 4:2:2 packed, raw video's (Basic Video 1.1).
pub const YUV422_PACKED: u16 = 0x0005;

/// A VIDEO_CLUSTER's `format` (Table 7-30).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct VideoClusterFormat(pub u8);

impl VideoClusterFormat {
    pub const MJPEG: Self = Self(0x04);
    pub const H264: Self = Self(0x05);
    pub const RVF: Self = Self(0x08);

    /// The cluster format a stream format is in: MJPEG, H.264 or raw video.
    pub fn of(format: StreamFormat) -> Option<Self> {
        match format.kind() {
            FormatKind::Cvf(Cvf::Mjpeg(_)) => Some(Self::MJPEG),
            FormatKind::Cvf(Cvf::H264) => Some(Self::H264),
            _ if format.0 >> 56 == 0x07 => Some(Self::RVF),
            _ => None,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::MJPEG => "MJPEG",
            Self::H264 => "H.264",
            Self::RVF => "Raw video",
            _ => "Video",
        }
    }

    fn color_space(self) -> u16 {
        match self {
            Self::MJPEG => YUV420_TRI_FULL,
            Self::RVF => YUV422_PACKED,
            _ => YUV420_TRI_VIDEO,
        }
    }
}

/// One codec a video stream carries, as its VIDEO_CLUSTER describes it.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct VideoCluster {
    pub format: VideoClusterFormat,
    /// Picture sizes offered or accepted, width and height in pixels.
    pub sizes: Vec<(u16, u16)>,
    /// The size sent, or on a listener the one preferred; MJPEG's follows the stream's format.
    pub current_size: (u16, u16),
    /// Frame rates offered or accepted, as 7.3.1 gives sampling rates: 30 is 30 a second.
    pub rates: Vec<u32>,
    pub current_rate: u32,
    /// Nanoseconds: a talker's capture to presentation less the max transit time, a listener's presentation to display.
    pub path_latency: u32,
}

impl VideoCluster {
    /// A cluster at the first of `sizes` and of `rates`.
    pub fn new(
        format: VideoClusterFormat,
        sizes: Vec<(u16, u16)>,
        rates: Vec<u32>,
        path_latency: u32,
    ) -> Self {
        Self {
            format,
            current_size: sizes.first().copied().unwrap_or_default(),
            current_rate: rates.first().copied().unwrap_or_default(),
            sizes,
            rates,
            path_latency,
        }
    }

    /// The same, sent or preferred at `size` and `rate`.
    pub fn at(mut self, size: (u16, u16), rate: u32) -> Self {
        self.current_size = size;
        self.current_rate = rate;
        self
    }
}

/// A controller changed what a video stream's cluster sends: its picture size (SET_VIDEO_FORMAT) or frame rate (SET_SAMPLING_RATE).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct VideoChange {
    pub input: bool,
    /// The STREAM_INPUT or STREAM_OUTPUT's index.
    pub stream: u16,
    pub format: VideoClusterFormat,
    pub size: (u16, u16),
    pub rate: u32,
}

/// A video stream's port: which stream, and its clusters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct VideoPort {
    pub(crate) input: bool,
    pub(crate) stream: u16,
    /// Its VIDEO_UNIT's index.
    pub(crate) unit: u16,
    pub(crate) clusters: Vec<VideoCluster>,
}

/// A video port's descriptor indices: its stream port's, its first cluster's, and its map's if it has one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Place {
    pub(crate) port: u16,
    pub(crate) base_cluster: u16,
    pub(crate) map: Option<u16>,
}

/// The entity's video streams, inputs first, each way's by unit, then in stream order.
#[derive(Debug, Clone, Default)]
pub(crate) struct Video {
    pub(crate) ports: Vec<VideoPort>,
}

impl Video {
    pub(crate) fn set(&mut self, input: bool, stream: u16, unit: u16, clusters: Vec<VideoCluster>) {
        self.ports
            .retain(|port| !(port.input == input && port.stream == stream));
        if !clusters.is_empty() {
            self.ports.push(VideoPort {
                input,
                stream,
                unit,
                clusters,
            });
        }
        self.ports
            .sort_by_key(|port| (!port.input, port.unit, port.stream));
    }

    /// How many VIDEO_UNITs it has: one for each unit index its streams name, none without video.
    pub(crate) fn units(&self) -> u16 {
        self.ports
            .iter()
            .map(|port| port.unit.saturating_add(1))
            .max()
            .unwrap_or(0)
    }

    /// The VIDEO_CLUSTER index of the first cluster of stream input or output `stream`.
    pub(crate) fn first_cluster(&self, input: bool, stream: u16) -> Option<u16> {
        let mut base = 0u16;
        for port in &self.ports {
            if port.input == input && port.stream == stream {
                return Some(base);
            }
            base += port.clusters.len() as u16;
        }
        None
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.ports.is_empty()
    }

    /// Each port's indices, after `audio_inputs` and `audio_outputs` audio stream ports.
    pub(crate) fn places(&self, audio_inputs: u16, audio_outputs: u16) -> Vec<Place> {
        let (mut inputs, mut outputs, mut cluster, mut map) = (audio_inputs, audio_outputs, 0, 0);
        self.ports
            .iter()
            .map(|port| {
                let next = if port.input {
                    &mut inputs
                } else {
                    &mut outputs
                };
                let place = Place {
                    port: *next,
                    base_cluster: cluster,
                    map: (port.clusters.len() == 1).then_some(map),
                };
                *next += 1;
                cluster += port.clusters.len() as u16;
                if place.map.is_some() {
                    map += 1;
                }
                place
            })
            .collect()
    }

    /// The port and cluster at VIDEO_CLUSTER `index`.
    pub(crate) fn cluster_at(&self, index: u16) -> Option<(usize, usize)> {
        let mut base = 0usize;
        for (at, port) in self.ports.iter().enumerate() {
            let offset = usize::from(index).checked_sub(base)?;
            if offset < port.clusters.len() {
                return Some((at, offset));
            }
            base += port.clusters.len();
        }
        None
    }

    /// The port at STREAM_PORT_INPUT or STREAM_PORT_OUTPUT `index`.
    pub(crate) fn port_at(&self, places: &[Place], input: bool, index: u16) -> Option<usize> {
        self.ports
            .iter()
            .zip(places)
            .position(|(port, place)| port.input == input && place.port == index)
    }
}

/// A descriptor's octets as they are written.
struct Out(Vec<u8>);

impl Out {
    fn new(descriptor_type: DescriptorType, index: u16) -> Self {
        let mut out = Self(Vec::with_capacity(160));
        out.u16(descriptor_type.0).u16(index);
        out
    }

    fn u8(&mut self, value: u8) -> &mut Self {
        self.0.push(value);
        self
    }

    fn u16(&mut self, value: u16) -> &mut Self {
        self.0.extend_from_slice(&value.to_be_bytes());
        self
    }

    fn u32(&mut self, value: u32) -> &mut Self {
        self.0.extend_from_slice(&value.to_be_bytes());
        self
    }

    fn name(&mut self, text: &str) -> &mut Self {
        self.0.extend_from_slice(&super::name_field(text));
        self
    }

    fn pad_to(&mut self, length: usize) -> &mut Self {
        if self.0.len() < length {
            self.0.resize(length, 0);
        }
        self
    }
}

/// A picture size as 7.3.10 gives it.
pub(crate) fn frame_size((width, height): (u16, u16)) -> u32 {
    (u32::from(width) << 16) | u32::from(height)
}

/// A cluster's current size: MJPEG's and raw video's are the stream's current format's where it gives one.
pub(crate) fn current_size(cluster: &VideoCluster, current_format: StreamFormat) -> (u16, u16) {
    if VideoClusterFormat::of(current_format) != Some(cluster.format) {
        return cluster.current_size;
    }
    let size = match current_format.kind() {
        FormatKind::Cvf(Cvf::Mjpeg(jpeg)) => (jpeg.width, jpeg.height),
        // Raw video's width and height, octets 4 to 7 (IEEE 1722-2016, I.2.9).
        _ if cluster.format == VideoClusterFormat::RVF => {
            let octets = current_format.0.to_be_bytes();
            (
                u16::from_be_bytes([octets[4], octets[5]]),
                u16::from_be_bytes([octets[6], octets[7]]),
            )
        }
        _ => return cluster.current_size,
    };
    if size.0 > 0 && size.1 > 0 {
        size
    } else {
        cluster.current_size
    }
}

/// VIDEO_UNIT `index`, with its video stream ports, after the audio ones and those of the units before it.
pub(crate) fn unit(
    index: u16,
    places: &[Place],
    ports: &[VideoPort],
    audio: (u16, u16),
) -> Vec<u8> {
    let count = |input: bool| {
        ports
            .iter()
            .filter(|port| port.input == input && port.unit == index)
            .count() as u16
    };
    let first = |input: bool| {
        let before = ports
            .iter()
            .filter(|port| port.input == input && port.unit < index)
            .count() as u16;
        let audio = if input { audio.0 } else { audio.1 };
        ports
            .iter()
            .zip(places)
            .find(|(port, _)| port.input == input && port.unit == index)
            .map_or(audio + before, |(_, place)| place.port)
    };
    let (inputs, outputs) = (count(true), count(false));
    let mut out = Out::new(DescriptorType::VIDEO_UNIT, index);
    out.name(&super::model::unit_name("Video", index))
        .u16(NO_STRING)
        .u16(0) // clock_domain_index
        .u16(inputs)
        .u16(first(true))
        .u16(outputs)
        .u16(first(false))
        .pad_to(UNIT_LENGTH);
    out.0
}

/// A video stream's STREAM_PORT_INPUT or STREAM_PORT_OUTPUT.
pub(crate) fn port(input: bool, place: Place, port: &VideoPort) -> Vec<u8> {
    let kind = if input {
        DescriptorType::STREAM_PORT_INPUT
    } else {
        DescriptorType::STREAM_PORT_OUTPUT
    };
    let mut out = Out::new(kind, place.port);
    out.u16(0) // clock_domain_index
        .u16(0) // port_flags
        .u16(0) // number_of_controls
        .u16(0) // base_control
        .u16(port.clusters.len() as u16)
        .u16(place.base_cluster)
        .u16(u16::from(place.map.is_some()))
        .u16(place.map.unwrap_or(0))
        .pad_to(28);
    out.0
}

/// A VIDEO_CLUSTER at `index`, of a stream on VIDEO_UNIT `unit` now in `current_format`.
pub(crate) fn cluster(
    index: u16,
    input: bool,
    unit: u16,
    cluster: &VideoCluster,
    current_format: StreamFormat,
) -> Vec<u8> {
    let (formats, rates, ratios, sizes, colors) = (
        1u16,
        cluster.rates.len() as u16,
        1u16,
        cluster.sizes.len() as u16,
        1u16,
    );
    let rates_at = CLUSTER_LISTS + 4 * formats;
    let ratios_at = rates_at + 4 * rates;
    let sizes_at = ratios_at + 2 * ratios;
    let colors_at = sizes_at + 4 * sizes;
    let ranges_at = colors_at + 2 * colors;
    let (signal_type, signal_index, block_latency) = if input {
        (DescriptorType::INVALID, 0, 0)
    } else {
        (DescriptorType::VIDEO_UNIT, unit, cluster.path_latency)
    };
    let color = cluster.format.color_space();
    let mut out = Out::new(DescriptorType::VIDEO_CLUSTER, index);
    out.name(cluster.format.name())
        .u16(NO_STRING)
        .u16(signal_type.0)
        .u16(signal_index)
        .u16(0) // signal_output
        .u32(cluster.path_latency)
        .u32(block_latency)
        .u8(cluster.format.0)
        .u32(NO_CONTENT_PROTECTION)
        .u16(CLUSTER_LISTS)
        .u16(formats)
        .u32(cluster.current_rate)
        .u16(rates_at)
        .u16(rates)
        .u16(SQUARE_PIXELS)
        .u16(ratios_at)
        .u16(ratios)
        .u32(frame_size(current_size(cluster, current_format)))
        .u16(sizes_at)
        .u16(sizes)
        .u16(color)
        .u16(colors_at)
        .u16(colors)
        .u32(0) // current_sampling_rate_range
        .u32(0)
        .u16(ranges_at)
        .u16(0)
        .u32(NO_CONTENT_PROTECTION);
    for rate in &cluster.rates {
        out.u32(*rate);
    }
    out.u16(SQUARE_PIXELS);
    for size in &cluster.sizes {
        out.u32(frame_size(*size));
    }
    out.u16(color);
    out.0
}

/// The VIDEO_MAP of a stream that carries one codec: its stream to its one cluster.
pub(crate) fn map(index: u16, stream: u16) -> Vec<u8> {
    let mut out = Out::new(DescriptorType::VIDEO_MAP, index);
    out.u16(8).u16(1).u16(stream).u16(0).u16(0).u16(0);
    out.0
}

/// The video format GET_VIDEO_FORMAT and SET_VIDEO_FORMAT answer, after the descriptor type and index.
pub(crate) fn format_fields(cluster: &VideoCluster, current_format: StreamFormat) -> [u8; 12] {
    let mut fields = [0; 12];
    fields[..4].copy_from_slice(&NO_CONTENT_PROTECTION.to_be_bytes());
    fields[4..6].copy_from_slice(&SQUARE_PIXELS.to_be_bytes());
    fields[6..8].copy_from_slice(&cluster.format.color_space().to_be_bytes());
    fields[8..].copy_from_slice(&frame_size(current_size(cluster, current_format)).to_be_bytes());
    fields
}

/// The cluster of `port` that carries `current_format`, else its first.
pub(crate) fn current_cluster(port: &VideoPort, current_format: StreamFormat) -> u16 {
    let format = VideoClusterFormat::of(current_format);
    port.clusters
        .iter()
        .position(|cluster| Some(cluster.format) == format)
        .unwrap_or(0) as u16
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mjpeg_720p() -> StreamFormat {
        StreamFormat(0x0302_0080_0001_a05a)
    }

    #[test]
    fn a_cluster_lists_its_sizes_and_rates_where_its_offsets_say() {
        let mjpeg = VideoCluster::new(
            VideoClusterFormat::MJPEG,
            Vec::from([(1280, 720), (1920, 1080)]),
            Vec::from([30, 15]),
            33_333_333,
        );
        let octets = cluster(2, false, 0, &mjpeg, mjpeg_720p());
        let u16_at = |at: usize| u16::from_be_bytes([octets[at], octets[at + 1]]);
        let u32_at = |at: usize| u32::from_be_bytes(octets[at..at + 4].try_into().unwrap());
        assert_eq!(u16_at(0), DescriptorType::VIDEO_CLUSTER.0);
        assert_eq!(u16_at(2), 2);
        assert_eq!(&octets[4..9], b"MJPEG");
        assert_eq!(u16_at(70), DescriptorType::VIDEO_UNIT.0);
        assert_eq!((u32_at(76), u32_at(80)), (33_333_333, 33_333_333));
        assert_eq!(octets[84], 0x04);
        assert_eq!(u32_at(93), 30);
        assert_eq!(u16_at(101), SQUARE_PIXELS);
        assert_eq!(u32_at(107), 0x0500_02d0);
        assert_eq!(u16_at(89), 133);
        let rates = usize::from(u16_at(97));
        assert_eq!((u32_at(rates), u32_at(rates + 4)), (30, 15));
        let sizes = usize::from(u16_at(111));
        assert_eq!(u16_at(113), 2);
        assert_eq!(u32_at(sizes + 4), 0x0780_0438);
        assert_eq!(usize::from(u16_at(129)), octets.len());
        // The stream's 1080p MJPEG format is the size the cluster states.
        let mjpeg_1080p = StreamFormat(0x0302_0080_0001_f087);
        assert_eq!(u32_at(107), frame_size((1280, 720)));
        let octets = cluster(2, false, 0, &mjpeg, mjpeg_1080p);
        assert_eq!(
            u32::from_be_bytes(octets[107..111].try_into().unwrap()),
            0x0780_0438
        );
        // So is raw video's, from its width and height.
        let raw = VideoCluster::new(
            VideoClusterFormat::RVF,
            Vec::from([(320, 240), (1280, 720)]),
            Vec::from([30]),
            0,
        );
        let raw_720p = StreamFormat(0x0700_0000_0500_02d0);
        assert_eq!(current_size(&raw, raw_720p), (1280, 720));
        assert_eq!(current_size(&raw, mjpeg_1080p), (320, 240));
    }

    #[test]
    fn ports_follow_the_audio_ones_and_one_codec_gets_a_map() {
        let mut video = Video::default();
        let h264 = VideoCluster::new(
            VideoClusterFormat::H264,
            Vec::from([(1280, 720)]),
            Vec::from([30]),
            0,
        );
        let mjpeg = VideoCluster::new(
            VideoClusterFormat::MJPEG,
            Vec::from([(1280, 720)]),
            Vec::from([30]),
            0,
        );
        video.set(false, 3, 0, Vec::from([mjpeg.clone(), h264.clone()]));
        video.set(true, 1, 0, Vec::from([mjpeg]));
        let places = video.places(2, 1);
        assert!(video.ports[0].input);
        assert_eq!(
            places[0],
            Place {
                port: 2,
                base_cluster: 0,
                map: Some(0)
            }
        );
        assert_eq!(
            places[1],
            Place {
                port: 1,
                base_cluster: 1,
                map: None
            }
        );
        assert_eq!(video.cluster_at(2), Some((1, 1)));
        assert_eq!(video.cluster_at(3), None);
        assert_eq!(video.port_at(&places, false, 1), Some(1));
        assert_eq!(
            current_cluster(&video.ports[1], StreamFormat(0x0302_0100_0000_0000)),
            1
        );
        let unit = unit(0, &places, &video.ports, (2, 1));
        assert_eq!(unit.len(), UNIT_LENGTH);
        assert_eq!(&unit[72..80], &[0, 1, 0, 2, 0, 1, 0, 1]);
    }
}
