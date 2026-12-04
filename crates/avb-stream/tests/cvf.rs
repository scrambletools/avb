//! Stored pictures, as FFmpeg coded them, sent as compressed video frames
//! and taken back whole: H.264's access units with each NAL unit as it
//! was coded, and JPEGs with the same size, tables and scan. That they
//! decode as before, which FFmpeg would show, follows from it. The
//! pictures are FFmpeg's test pattern, made by `tests/data/make.sh`.

use avb_stream::cvf::{self, Codec, Pdu, h264, jpeg};

const STREAM: u64 = 0x8c1f_6436_c180_0000;

/// Room for a frame's RFC payload: an Ethernet payload of 1500 octets,
/// less the AVTP header and H.264's timestamp.
const ROOM: usize = 1500 - 24 - 4;

/// 30 pictures, IDR pictures 0, 10 and 20.
const H264: &[u8] = include_bytes!("data/testsrc2-320x240.h264");
/// Three pictures each: 4:2:0, and FFmpeg's 4:2:2, its chrominance at 1
/// by 2 under luminance at 2 by 2, which none of RFC 2435's types is.
const MJPEG_420: &[u8] = include_bytes!("data/testsrc2-320x240-420.mjpeg");
const MJPEG_422: &[u8] = include_bytes!("data/testsrc2-320x240-422.mjpeg");

/// An H.264 stream's access units, each NAL unit after a start code: a
/// unit starts at a picture's first slice, whose first_mb_in_slice is 0
/// (a lone 1 bit), or at the SEI and parameter sets ahead of it.
fn access_units(stream: &[u8]) -> Vec<Vec<u8>> {
    let mut units: Vec<Vec<u8>> = Vec::new();
    let mut sliced = false;
    for nal in h264::nal_units(stream) {
        let kind = nal[0] & 0x1f;
        let slice = matches!(kind, 1 | 5);
        let first = slice && nal.get(1).is_some_and(|octet| octet & 0x80 != 0);
        if units.is_empty() || (sliced && (first || matches!(kind, 6..=9))) {
            units.push(Vec::new());
            sliced = false;
        }
        let unit = units.last_mut().expect("a unit");
        unit.extend_from_slice(&[0, 0, 0, 1]);
        unit.extend_from_slice(nal);
        sliced |= slice;
    }
    units
}

fn is_idr(unit: &[u8]) -> bool {
    h264::nal_units(unit).iter().any(|nal| nal[0] & 0x1f == 5)
}

/// An MJPEG file's pictures, each to its EOI, which a scan never holds,
/// its 0xff octets stuffed.
fn jpegs(file: &[u8]) -> Vec<&[u8]> {
    let mut pictures = Vec::new();
    let mut start = 0;
    for at in 1..file.len() {
        if file[at - 1] == 0xff && file[at] == 0xd9 {
            pictures.push(&file[start..=at]);
            start = at + 1;
        }
    }
    pictures
}

/// Sends each picture's payloads as compressed video frames, numbered on
/// from 0, but for those `lost` names by picture and payload, and takes
/// them back through `take`: what each picture's last frame gave, `None`
/// where it was lost or gave nothing.
fn sent(
    codec: Codec,
    pictures: &[Vec<Vec<u8>>],
    lost: impl Fn(usize, usize) -> bool,
    mut take: impl FnMut(&Pdu<'_>) -> Option<Vec<u8>>,
) -> Vec<Option<Vec<u8>>> {
    let mut sequence = 0u8;
    let mut avtpdu = Vec::new();
    let mut back = Vec::new();
    for (index, payloads) in pictures.iter().enumerate() {
        let mut got = None;
        for (part, payload) in payloads.iter().enumerate() {
            let last = part + 1 == payloads.len();
            let time = index as u32 * 33_333_333;
            cvf::build(
                &mut avtpdu,
                &Pdu {
                    stream_id: STREAM,
                    sequence,
                    timestamp: last.then_some(time),
                    h264_timestamp: (codec == Codec::H264).then_some(time),
                    codec,
                    marker: last,
                    payload,
                },
            );
            sequence = sequence.wrapping_add(1);
            if lost(index, part) {
                continue;
            }
            let pdu = cvf::parse(&avtpdu).expect("a frame reads back");
            assert_eq!(
                (pdu.stream_id, pdu.codec, pdu.marker),
                (STREAM, codec, last)
            );
            got = take(&pdu);
        }
        back.push(got);
    }
    back
}

fn h264_payloads(units: &[Vec<u8>]) -> Vec<Vec<Vec<u8>>> {
    units
        .iter()
        .map(|unit| h264::packetize(unit, ROOM))
        .collect()
}

#[test]
fn the_stored_pictures_are_as_described() {
    let units = access_units(H264);
    assert_eq!(units.len(), 30);
    let idr: Vec<usize> = (0..units.len()).filter(|&i| is_idr(&units[i])).collect();
    assert_eq!(idr, [0, 10, 20]);
    // Each IDR picture brings its parameter sets, and takes FU-A
    // fragments.
    let payloads = h264_payloads(&units);
    for &i in &idr {
        let kinds: Vec<u8> = h264::nal_units(&units[i])
            .iter()
            .map(|nal| nal[0] & 0x1f)
            .collect();
        assert!(kinds.contains(&7) && kinds.contains(&8), "{kinds:?}");
        assert!(payloads[i].len() > 3);
    }
    let pictures = jpegs(MJPEG_420);
    assert_eq!(pictures.len(), 3);
    for picture in pictures {
        let parts = jpeg::parts(picture).expect("a baseline JPEG RFC 2435 carries");
        assert_eq!((parts.kind, parts.width, parts.height), (1, 320, 240));
        assert!(matches!(parts.tables.len(), 64 | 128));
        assert!(parts.scan.len() > ROOM);
    }
}

/// FFmpeg's 4:2:2 is no picture RFC 2435 can send: taken for 4:2:0 by its
/// luminance alone, it would come back wrong.
#[test]
fn a_jpeg_rfc_2435_cannot_describe_is_not_sent() {
    let pictures = jpegs(MJPEG_422);
    assert_eq!(pictures.len(), 3);
    for picture in pictures {
        assert_eq!(jpeg::parts(picture), None);
        assert_eq!(jpeg::packetize(picture, ROOM + 4), None);
    }
}

#[test]
fn h264_pictures_come_back_as_coded() {
    let units = access_units(H264);
    let mut depacketizer = h264::Depacketizer::new();
    let mut keys = Vec::new();
    let back = sent(
        Codec::H264,
        &h264_payloads(&units),
        |_, _| false,
        |pdu| {
            let unit = depacketizer.push(pdu.sequence, pdu.payload, pdu.marker)?;
            keys.push(unit.key);
            Some(unit.data)
        },
    );
    for (index, (unit, back)) in units.iter().zip(&back).enumerate() {
        let back = back.as_ref().unwrap_or_else(|| panic!("picture {index}"));
        assert_eq!(
            h264::nal_units(back),
            h264::nal_units(unit),
            "picture {index}"
        );
    }
    let expected: Vec<bool> = units.iter().map(|unit| is_idr(unit)).collect();
    assert_eq!(keys, expected);
    assert_eq!(depacketizer.dropped, 0);
}

/// A picture lost whole, its frames' numbers skipped, leaves out those
/// after it up to the next IDR picture, which is kept. A frame lost in an
/// IDR picture's middle leaves it out, and those after it to the next.
#[test]
fn h264_pictures_after_a_loss_wait_for_an_idr_picture() {
    let units = access_units(H264);
    let mut depacketizer = h264::Depacketizer::new();
    let back = sent(
        Codec::H264,
        &h264_payloads(&units),
        |picture, part| picture == 3 || (picture == 10 && part == 1),
        |pdu| {
            depacketizer
                .push(pdu.sequence, pdu.payload, pdu.marker)
                .map(|unit| unit.data)
        },
    );
    let kept: Vec<usize> = (0..back.len()).filter(|&i| back[i].is_some()).collect();
    assert_eq!(kept, [0, 1, 2, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29]);
    // 4 to 9, then 10 to 19; 3 was never seen.
    assert_eq!(depacketizer.dropped, 16);
    for &index in &kept {
        assert_eq!(
            h264::nal_units(back[index].as_ref().expect("kept")),
            h264::nal_units(&units[index])
        );
    }
}

fn jpeg_payloads(pictures: &[&[u8]]) -> Vec<Vec<Vec<u8>>> {
    pictures
        .iter()
        .map(|picture| jpeg::packetize(picture, ROOM + 4).expect("a baseline JPEG"))
        .collect()
}

#[test]
fn jpeg_pictures_come_back_with_their_size_tables_and_scan() {
    let pictures = jpegs(MJPEG_420);
    let mut depacketizer = jpeg::Depacketizer::new();
    let back = sent(
        Codec::Mjpeg,
        &jpeg_payloads(&pictures),
        |_, _| false,
        |pdu| depacketizer.push(pdu.sequence, pdu.payload, pdu.marker),
    );
    for (picture, back) in pictures.iter().zip(&back) {
        let back = back.as_ref().expect("a picture");
        assert!(jpeg::parts(back).is_some());
        assert_eq!(jpeg::parts(back), jpeg::parts(picture));
    }
    assert_eq!(depacketizer.dropped, 0);
}

#[test]
fn a_jpeg_missing_a_fragment_is_left_out() {
    let pictures = jpegs(MJPEG_420);
    let mut depacketizer = jpeg::Depacketizer::new();
    let back = sent(
        Codec::Mjpeg,
        &jpeg_payloads(&pictures),
        |picture, part| picture == 1 && part == 1,
        |pdu| depacketizer.push(pdu.sequence, pdu.payload, pdu.marker),
    );
    assert!(back[0].is_some() && back[1].is_none() && back[2].is_some());
    assert_eq!(depacketizer.dropped, 1);
    assert_eq!(
        jpeg::parts(back[2].as_ref().expect("a picture")),
        jpeg::parts(pictures[2])
    );
}

/// The stored pictures, in Ethernet frames to the stream's address, reach
/// a player through what the receiving thread runs, counted.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn a_streams_frames_are_taken_picture_by_picture() {
    use std::sync::Arc;
    use std::sync::mpsc::sync_channel;

    use avb_stream::MediaClock;
    use avb_stream::cvf::Counts;
    use avb_stream::cvf::receive::Taking;

    let units = access_units(H264);
    let payloads = h264_payloads(&units);
    let (sink, pictures) = sync_channel(units.len());
    let counts = Arc::new(Counts::default());
    let mut taking = Taking::new(STREAM, sink, counts.clone(), MediaClock::monotonic());
    let mut frames = 0;
    sent(
        Codec::H264,
        &payloads,
        |_, _| false,
        |pdu| {
            let mut avtpdu = Vec::new();
            cvf::build(&mut avtpdu, pdu);
            // To the stream's address, with a VLAN tag.
            let mut frame = vec![0x91, 0xe0, 0xf0, 0, 0x12, 1, 0, 1, 2, 3, 4, 5];
            frame.extend_from_slice(&[0x81, 0x00, 0x40, 0x02, 0x22, 0xf0]);
            frame.extend_from_slice(&avtpdu);
            assert!(taking.frame(&frame));
            frames += 1;
            None
        },
    );
    let taken: Vec<_> = pictures.try_iter().collect();
    assert_eq!(taken.len(), units.len());
    for (coded, unit) in taken.iter().zip(&units) {
        assert_eq!(coded.codec, Codec::H264);
        assert_eq!(coded.key, is_idr(unit));
        assert_eq!(h264::nal_units(&coded.data), h264::nal_units(unit));
        // The monotonic clock keeps no gPTP time: shown as they come.
        assert_eq!(coded.at, None);
    }
    assert_eq!(counts.read(), [frames, 0, units.len() as u64, 0, 0, 0]);
}
