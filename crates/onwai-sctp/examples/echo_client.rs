//! Send one message and print the echo, then shut the association down gracefully.
//!
//! `cargo run -p onwai-sctp --example echo_client [server-addr ...]`   (default 127.0.0.1:38412; several addresses of one
//! multi-homed server may be given).

use onwai_sctp::{Event, OutMessage, SctpAssociation, SctpConfig};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut peers: Vec<std::net::SocketAddr> = std::env::args()
        .skip(1)
        .map(|a| a.parse())
        .collect::<Result<_, _>>()?;
    if peers.is_empty() {
        peers.push("127.0.0.1:38412".parse()?);
    }
    let assoc = SctpAssociation::connect(&SctpConfig::default(), &peers).await?;
    println!(
        "up: peer addresses {:?}, {} outbound streams",
        assoc.peer_addrs()?,
        assoc.out_streams()
    );

    assoc
        .send(&OutMessage::new(1, 60, b"hello".to_vec()))
        .await?;
    loop {
        match assoc.recv().await? {
            Event::Message(m) => {
                println!(
                    "echo on stream {}: {:?}",
                    m.stream,
                    String::from_utf8_lossy(&m.data)
                );
                break;
            }
            Event::Notification(n) => println!("notification: {n:?}"),
            _ => {}
        }
    }
    assoc.shutdown().await?;
    println!("closed gracefully");
    Ok(())
}
