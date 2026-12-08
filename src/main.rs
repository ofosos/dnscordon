use std::error::Error;
use std::time::Duration;

use mio::net::{UdpSocket};
use mio::{Events, Interest, Poll, Token};
use mio_channel;

use dnscordon::{BytePacketBuffer, IncomingDnsPacket};

const SERVER: Token = Token(0);
const CLIENT: Token = Token(1);
const CHANNEL: Token = Token(2);

fn main() -> Result<(), Box<dyn Error>> {
    let mut poll = Poll::new()?;
    let mut events = Events::with_capacity(128);

    let addr_server = "127.0.0.1:53".parse()?;
    let mut server = UdpSocket::bind(addr_server)?;

    let upstream = "9.9.9.9:53".parse()?;

    let addr_client = "127.0.0.1:0".parse()?;
    let mut client = UdpSocket::bind(addr_client)?;

    client.connect(upstream)?;

    let (tx, mut rx) = mio_channel::channel();

	poll.registry().register(&mut rx, CHANNEL, mio::Interest::READABLE)?;

    poll.registry()
        .register(&mut server, SERVER, Interest::READABLE)?;

    // Register the socket.
    poll.registry()
        .register(&mut client, CLIENT, Interest::READABLE | Interest::WRITABLE)?;

    let mut buffer = BytePacketBuffer::new();
	let mut out_buffer = BytePacketBuffer::new();
	let mut events = Events::with_capacity(128);

	let mut packets_in: Vec<IncomingDnsPacket> = Vec::new();
	let mut packets_out: Vec<IncomingDnsPacket> = Vec::new();

	loop {
	    poll.poll(&mut events, Some(Duration::from_millis(20)))?;
	    for event in events.iter() {
	        match event.token() {
	            CLIENT => {
	            	if !packets_in.is_empty() {
	            		packets_out.pop().ok_or(()).unwrap().packet.write(&mut out_buffer);
		                let bytes_sent = client.send(&out_buffer.buf)?;
		                println!("sent {:?} bytes", bytes_sent);
		                out_buffer = BytePacketBuffer::new();
		            }
	            },
	            SERVER => {
	                let (num_recv, from_addr) = server.recv_from(&mut buffer.buf)?;
	                buffer = BytePacketBuffer::new();
	            }
	            _ => unreachable!()
	        }
	    }
	}
}
