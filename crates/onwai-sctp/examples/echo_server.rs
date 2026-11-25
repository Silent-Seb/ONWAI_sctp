//! Echo every SCTP message back on the stream it came in on, and print the notifications.
//!
//! `cargo run -p onwai-sctp --example echo_server [listen-addr]`   (default 127.0.0.1:38412)
//! Needs the kernel `sctp` module (`sudo modprobe sctp`).

use onwai_sctp::{Event, InitParams, OutMessage, SctpConfig, SctpListener};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let addr = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "127.0.0.1:38412".into());
    let cfg = SctpConfig::builder()
        .local([addr.parse()?])
        .init(InitParams::default().streams(8, 8))
        .build()?;
    let listener = SctpListener::bind(&cfg)?;
    println!("listening on {:?}", listener.local_addrs()?);

    loop {
        let (assoc, peer) = listener.accept().await?;
        println!(
            "association {} from {:?}, {} streams",
            peer.assoc_id, peer.addrs, peer.out_streams
        );
        tokio::spawn(async move {
            loop {
                match assoc.recv().await {
                    Ok(Event::Message(m)) => {
                        println!(
                            "stream {} ppid {}: {} bytes",
                            m.stream,
                            m.ppid,
                            m.data.len()
                        );
                        if let Err(e) = assoc.send(&OutMessage::new(m.stream, m.ppid, m.data)).await
                        {
                            println!("send failed: {e}");
                            break;
                        }
                    }
                    Ok(Event::Notification(n)) => println!("notification: {n:?}"),
                    Ok(_) => {}
                    Err(e) => {
                        println!("association over: {e}");
                        break;
                    }
                }
            }
        });
    }
}
