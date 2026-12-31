//! An app's side of the helper: `sandboxed OUT IN` on two ports joined to each other.

#[cfg(not(target_os = "macos"))]
fn main() {}

#[cfg(target_os = "macos")]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use std::time::Duration;

    use avb_net::stream::{FrameReceiver, FrameSender};
    use avb_net::{MacAddress, Socket, broker};

    let wait = Some(Duration::from_millis(500));
    let stream = MacAddress([0x91, 0xe0, 0xf0, 0, 0x12, 0x34]);
    let other = MacAddress([0x91, 0xe0, 0xf0, 0, 0x56, 0x78]);
    let mut ports = std::env::args().skip(1);
    let (Some(out), Some(into)) = (ports.next(), ports.next()) else {
        return Err("two ports are needed".into());
    };

    println!("in the App Sandbox: {}", avb_helper::in_sandbox());
    println!("a device opened here: {:?}", FrameSender::open(&out).err());
    let helper = avb_helper::connect()?;
    broker::install(Some(helper.clone()));

    let receiver = FrameReceiver::open(&into, 2, &[stream])?;
    let sender = FrameSender::open(&out)?;
    let mut frame = vec![0u8; 1500];
    frame[6..18].copy_from_slice(&[2, 0, 0, 0, 0, 1, 0x81, 0, 0x60, 2, 0x22, 0xf0]);
    frame[18] = 2;
    let mut buffer = vec![0; 2048];
    let (mut came, count) = (0, 2000);
    for number in 0..count {
        frame[..6].copy_from_slice(&if number % 2 == 0 { stream } else { other }.0);
        sender.send(&frame)?;
        if number % 2 == 0 {
            came += i32::from(receiver.receive(&mut buffer, wait)? == Some(frame.len()));
        }
    }
    println!(
        "stream frames: {came} of {}, {} lost",
        count / 2,
        receiver.dropped()
    );
    assert_eq!(came, count / 2);
    assert_eq!(
        receiver.receive(&mut buffer, Some(Duration::from_millis(50)))?,
        None
    );

    let (one, two) = (Socket::open(&out, 0x22f0)?, Socket::open(&into, 0x22f0)?);
    two.join_multicast(stream)?;
    two.keep_payloads_starting(0xfa..=0xff)?;
    for subtype in [2, 0xfa, 0xfc] {
        one.send(stream, &[subtype; 46])?;
    }
    let mut taken = Vec::new();
    while let Some(received) = two.receive(&mut buffer, wait)? {
        taken.push(buffer[..received.length][0]);
    }
    println!("control frames: {taken:x?}");
    assert_eq!(taken, [0xfa, 0xfc]);
    assert!(
        Socket::open(&into, 0x0800).is_err(),
        "the helper gave IP traffic"
    );

    std::thread::sleep(Duration::from_millis(500));
    println!("network time: {:?}", helper.line());
    drop((receiver, sender, one, two));
    assert!(helper.is_there());
    println!("all of it works");
    Ok(())
}
