//! Integration & negative tests for Quai's off-chain `X25519 + ML-KEM-768`
//! hybrid transport channel (`quai_network::pq_transport`) covering live TCP
//! Stratum session encryption, handshake latency, throughput, and tamper/MITM rejection.

use quai_network::pq_transport::{
    server_accept_authenticated_deterministic, server_accept_deterministic, verify_client_confirm,
    ClientHandshake, PqChannel, PqTransportError, RecordCipher, ServerIdentity,
    FLAG_SERVER_MLDSA44_AUTH, SUITE_RESERVED_HQC,
};
use std::time::Instant;
use tokio::net::{TcpListener, TcpStream};

#[test]
fn deterministic_hybrid_handshake_and_tamper_rejection() {
    let purpose = b"quai-p2p-v1";
    let (hs, hello) =
        ClientHandshake::initiate_deterministic(purpose, [0x11; 32], [0x22; 32], [0x33; 32])
            .expect("client initiate");
    let (srv_hello, srv_keys) =
        server_accept_deterministic(purpose, &hello, [0x44; 32], [0x55; 32])
            .expect("server accept");
    let (cli_keys, cli_confirm) = hs.finish(&srv_hello).expect("client finish");
    verify_client_confirm(&srv_keys, &cli_confirm).expect("server verify confirm");

    assert_eq!(cli_keys.transcript_hash, srv_keys.transcript_hash);
    assert_eq!(cli_keys.c2s_key, srv_keys.c2s_key);
    assert_eq!(cli_keys.s2c_key, srv_keys.s2c_key);
    assert_eq!(cli_keys.c2s_iv, srv_keys.c2s_iv);
    assert_eq!(cli_keys.s2c_iv, srv_keys.s2c_iv);

    // 1. Corrupt 1 bit in ML-KEM-768 ciphertext -> implicit rejection -> confirm MAC fails!
    let (hs_bad_kem, hello_bad_kem) =
        ClientHandshake::initiate_deterministic(purpose, [0x11; 32], [0x22; 32], [0x33; 32])
            .expect("init");
    let (mut bad_srv_hello, _) =
        server_accept_deterministic(purpose, &hello_bad_kem, [0x44; 32], [0x55; 32])
            .expect("accept");
    bad_srv_hello[8 + 32 + 100] ^= 0x01; // flip 1 bit inside ML-KEM-768 ct
    assert_eq!(
        hs_bad_kem.finish(&bad_srv_hello).unwrap_err(),
        PqTransportError::KeyConfirmFailed
    );

    // 2. Corrupt 1 bit in server X25519 public key -> confirm MAC fails!
    let (hs_bad_x, hello_bad_x) =
        ClientHandshake::initiate_deterministic(purpose, [0x11; 32], [0x22; 32], [0x33; 32])
            .expect("init");
    let (mut bad_srv_x, _) =
        server_accept_deterministic(purpose, &hello_bad_x, [0x44; 32], [0x55; 32])
            .expect("accept");
    bad_srv_x[8 + 5] ^= 0x01; // flip 1 bit inside server X25519 pk
    assert_eq!(
        hs_bad_x.finish(&bad_srv_x).unwrap_err(),
        PqTransportError::KeyConfirmFailed
    );

    // 3. Purpose mismatch (cross-protocol downgrade Stratum <-> P2P) rejected!
    assert_eq!(
        server_accept_deterministic(b"quai-stratum-v1", &hello, [0x44; 32], [0x55; 32])
            .unwrap_err(),
        PqTransportError::PurposeMismatch
    );

    // 4. Reserved HQC suite (0x02) cleanly rejected until activated!
    let mut hqc_hello = hello.clone();
    hqc_hello[5] = SUITE_RESERVED_HQC;
    assert_eq!(
        server_accept_deterministic(purpose, &hqc_hello, [0x44; 32], [0x55; 32]).unwrap_err(),
        PqTransportError::UnsupportedSuite(SUITE_RESERVED_HQC)
    );

    // 5. AEAD ciphertext tampering & replay rejection + fail-closed poisoning
    let mut c_rec = RecordCipher::from_keys(&cli_keys, true);
    let mut s_rec = RecordCipher::from_keys(&srv_keys, false);
    let ct0 = c_rec.seal(b"mining.subscribe").expect("seal");
    let ct1 = c_rec.seal(b"mining.submit").expect("seal");
    assert_eq!(s_rec.open(&ct0).expect("open 0"), b"mining.subscribe");
    // Replaying frame 0 at seq 1 must fail authentication & poison channel!
    assert_eq!(s_rec.open(&ct0).unwrap_err(), PqTransportError::DecryptFailed);
    assert_eq!(s_rec.open(&ct1).unwrap_err(), PqTransportError::ChannelPoisoned);

    // 6. Authenticated ML-DSA-44 endpoint handshake + MITM / wrong-key / downgrade rejection
    let srv_id = ServerIdentity::from_seed([0x77; 32]);
    let wrong_id = ServerIdentity::from_seed([0x88; 32]);
    let (ahs, ahello) = ClientHandshake::initiate_deterministic_with_flags(
        b"quai-stratum-v1",
        FLAG_SERVER_MLDSA44_AUTH,
        [0x12; 32],
        [0x23; 32],
        [0x34; 32],
    )
    .expect("auth init");
    let (asrv_hello, asrv_keys) = server_accept_authenticated_deterministic(
        b"quai-stratum-v1",
        &ahello,
        &srv_id,
        [0x45; 32],
        [0x56; 32],
    )
    .expect("auth accept");
    let (acli_keys, aconfirm) = ahs
        .finish_authenticated(&asrv_hello, &srv_id.public_key_bytes())
        .expect("auth finish");
    verify_client_confirm(&asrv_keys, &aconfirm).expect("auth confirm");
    assert_eq!(acli_keys.transcript_hash, asrv_keys.transcript_hash);

    // Wrong pinned pool key (MITM impersonation) -> PeerAuthFailed
    let (ahs_wrong, ahello_wrong) = ClientHandshake::initiate_deterministic_with_flags(
        b"quai-stratum-v1",
        FLAG_SERVER_MLDSA44_AUTH,
        [0x12; 32],
        [0x23; 32],
        [0x34; 32],
    )
    .expect("auth init");
    let (asrv_wrong, _) = server_accept_authenticated_deterministic(
        b"quai-stratum-v1",
        &ahello_wrong,
        &srv_id,
        [0x45; 32],
        [0x56; 32],
    )
    .expect("auth accept");
    assert_eq!(
        ahs_wrong
            .finish_authenticated(&asrv_wrong, &wrong_id.public_key_bytes())
            .unwrap_err(),
        PqTransportError::PeerAuthFailed
    );

    // Client stripping auth flag against authenticated server -> PeerAuthFailed
    assert_eq!(
        server_accept_authenticated_deterministic(
            b"quai-p2p-v1",
            &hello,
            &srv_id,
            [0x45; 32],
            [0x56; 32]
        )
        .unwrap_err(),
        PqTransportError::PeerAuthFailed
    );
}

#[tokio::test]
async fn live_tcp_stratum_over_hybrid_x25519_mlkem768_and_benchmark() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");

    let srv_task = tokio::spawn(async move {
        let (sock, _) = listener.accept().await.expect("accept tcp");
        let mut ch = PqChannel::accept(sock, b"quai-stratum-v1")
            .await
            .expect("server pq accept");
        let sub = ch.recv_frame().await.expect("recv subscribe");
        assert!(String::from_utf8_lossy(&sub).contains("mining.subscribe"));
        ch.send_frame(br#"{"id":1,"result":[["mining.notify","pq01"],"deadbeef",4],"error":null}"#)
            .await
            .expect("send sub resp");
        ch.send_frame(
            br#"{"id":null,"method":"mining.notify","params":["job-1","0000","0100","0000",[],true]}"#,
        )
        .await
        .expect("send notify");
        let submit = ch.recv_frame().await.expect("recv submit");
        assert!(String::from_utf8_lossy(&submit).contains("mining.submit"));
        ch.send_frame(br#"{"id":2,"result":true,"error":null}"#)
            .await
            .expect("send submit ack");
        // Stream 1 MiB encrypted payload to verify bulk framing
        let bulk = ch.recv_frame().await.expect("recv 1MiB");
        assert_eq!(bulk.len(), 1024 * 1024);
        ch.transcript_hash()
    });

    let t0 = Instant::now();
    let sock = TcpStream::connect(addr).await.expect("connect tcp");
    let mut client = PqChannel::connect(sock, b"quai-stratum-v1")
        .await
        .expect("client pq connect");
    let hs_us = t0.elapsed().as_micros();

    client
        .send_frame(br#"{"id":1,"method":"mining.subscribe","params":["quai-miner-pq/1.0"]}"#)
        .await
        .expect("send sub");
    let resp = client.recv_frame().await.expect("recv resp");
    assert!(String::from_utf8_lossy(&resp).contains("deadbeef"));
    let notify = client.recv_frame().await.expect("recv notify");
    assert!(String::from_utf8_lossy(&notify).contains("job-1"));
    client
        .send_frame(br#"{"id":2,"method":"mining.submit","params":["worker1","job-1","00000000","674e0000","12345678"]}"#)
        .await
        .expect("send submit");
    let ack = client.recv_frame().await.expect("recv ack");
    assert!(String::from_utf8_lossy(&ack).contains("true"));

    let payload = vec![0xA5u8; 1024 * 1024];
    let t_bulk = Instant::now();
    client.send_frame(&payload).await.expect("send 1MiB");
    let srv_hash = srv_task.await.expect("server join");
    let bulk_us = t_bulk.elapsed().as_micros().max(1);
    assert_eq!(client.transcript_hash(), srv_hash);

    // Measure 50 full local X25519+ML-KEM-768 handshakes for accurate CPU cost
    let mut hs_total_us = 0u128;
    for _ in 0..50 {
        let th = Instant::now();
        let (hs, hello) = ClientHandshake::initiate(b"quai-p2p-v1").expect("init");
        let (srv_hello, srv_keys) =
            quai_network::pq_transport::server_accept(b"quai-p2p-v1", &hello).expect("accept");
        let (cli_keys, confirm) = hs.finish(&srv_hello).expect("finish");
        verify_client_confirm(&srv_keys, &confirm).expect("confirm");
        assert_eq!(cli_keys.transcript_hash, srv_keys.transcript_hash);
        hs_total_us += th.elapsed().as_micros();
    }
    let avg_hs_us = hs_total_us as f64 / 50.0;
    let mib_per_sec = 1e6 / (bulk_us as f64);
    eprintln!(
        "[PQ-HYBRID-TRANSPORT] live TCP handshake={hs_us} us | avg crypto handshake={avg_hs_us:.1} us | 1 MiB AES-256-GCM TCP={mib_per_sec:.1} MiB/s"
    );
}
