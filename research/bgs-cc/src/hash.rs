//! Local QBG1 instantiation. Tree addresses are fixed-width and big endian.
//! Fast paths cache the SHA-256 state after the 64-byte public prefix.
use sha2::{Digest, Sha256, compress256, digest::core_api::Block};

pub type Node = [u8; 16];
pub type Digest32 = [u8; 32];
pub const ZERO: Node = [0; 16];

#[derive(Default, Clone, Copy)]
pub struct Addr {
    pub index: u128,
    pub coord: usize,
    pub bucket: usize,
    pub layer: usize,
    pub depth: usize,
    pub owner: usize,
    pub pos: usize,
}

impl Addr {
    fn write(self, b: &mut [u8], role: u8, step: usize) {
        debug_assert!(self.index < (1 << 66) && self.coord < 64);
        b[0] = role;
        b[1] = self.coord as u8 | ((self.index >> 64) as u8) << 6;
        b[2..4].copy_from_slice(&(self.bucket as u16).to_be_bytes());
        b[4] = self.layer as u8;
        b[5] = self.depth as u8;
        b[6..8].copy_from_slice(&(self.owner as u16).to_be_bytes());
        b[8..12].copy_from_slice(&(self.pos as u32).to_be_bytes());
        b[12..20].copy_from_slice(&(self.index as u64).to_be_bytes());
        b[20..22].copy_from_slice(&(step as u16).to_be_bytes());
    }
}

#[derive(Clone)]
pub struct Context {
    prefix: [u8; 64],
    state: [u32; 8],
}

fn pad(n: usize) -> Block<Sha256> {
    debug_assert!(n < 56);
    let mut b = Block::<Sha256>::default();
    b[n] = 0x80;
    b[56..].copy_from_slice(&(((64 + n) * 8) as u64).to_be_bytes());
    b
}

impl Context {
    pub fn new(suite: u8, seed: Node) -> Self {
        let mut prefix = [0u8; 64];
        prefix[..4].copy_from_slice(b"QBG1");
        prefix[4] = suite;
        prefix[5..21].copy_from_slice(&seed);
        let mut state = [
            0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
            0x5be0cd19,
        ];
        compress256(&mut state, &[prefix.into()]);
        Self { prefix, state }
    }
    #[inline]
    fn block(&self, b: &Block<Sha256>) -> Node {
        let mut state = self.state;
        compress256(&mut state, std::slice::from_ref(b));
        let mut node = ZERO;
        for (out, v) in node.chunks_exact_mut(4).zip(state) {
            out.copy_from_slice(&v.to_be_bytes());
        }
        node
    }
    pub fn nonce(&self, prf: Node, msg: &Digest32) -> Node {
        Sha256::new()
            .chain_update(self.prefix)
            .chain_update([0x22])
            .chain_update(prf)
            .chain_update(msg)
            .finalize()[..16]
            .try_into()
            .unwrap()
    }
    pub fn message(&self, nonce: Node, root: Node, msg: &Digest32) -> Digest32 {
        Sha256::new()
            .chain_update(self.prefix)
            .chain_update([0x20])
            .chain_update(nonce)
            .chain_update(root)
            .chain_update(msg)
            .finalize()
            .into()
    }
    pub fn encoding(&self, msg: Digest32) -> Counter<'_> {
        let mut b = pad(41);
        b[0] = 0x21;
        b[1..33].copy_from_slice(&msg);
        Counter { ctx: self, b }
    }
    pub fn one(&self, role: u8, a: Addr, step: usize, input: Node) -> Node {
        let mut b = pad(38);
        a.write(&mut b, role, step);
        b[22..38].copy_from_slice(&input);
        self.block(&b)
    }
    pub fn pair(&self, role: u8, a: Addr, left: Node, right: Node) -> Node {
        let mut b = pad(54);
        a.write(&mut b, role, 0);
        b[22..38].copy_from_slice(&left);
        b[38..54].copy_from_slice(&right);
        self.block(&b)
    }
    pub fn chain(&self, role: u8, a: Addr, mut x: Node, start: usize, end: usize) -> Node {
        let mut b = pad(38);
        a.write(&mut b, role, 0);
        for i in start..end {
            b[20..22].copy_from_slice(&(i as u16).to_be_bytes());
            b[22..38].copy_from_slice(&x);
            x = self.block(&b);
        }
        x
    }
    pub fn compress_wots(&self, a: Addr, values: &[Node]) -> Node {
        let mut addr = [0u8; 22];
        a.write(&mut addr, 11, 0);
        Sha256::new()
            .chain_update(self.prefix)
            .chain_update(addr)
            .chain_update(values.as_flattened())
            .finalize()[..16]
            .try_into()
            .unwrap()
    }
}

pub struct Counter<'a> {
    ctx: &'a Context,
    b: Block<Sha256>,
}
impl Counter<'_> {
    pub fn eval(&mut self, counter: u32, alpha: u32) -> Node {
        self.b[33..37].copy_from_slice(&counter.to_be_bytes());
        self.b[37..41].copy_from_slice(&alpha.to_be_bytes());
        self.ctx.block(&self.b)
    }
}

#[test]
fn sha256_equivalence() {
    let ctx = Context::new(1, [3; 16]);
    let addr = Addr {
        index: (3 << 64) + 9,
        coord: 3,
        ..Addr::default()
    };
    let mut a = [0; 22];
    addr.write(&mut a, 4, 6);
    assert_eq!(a[1], 195);
    let hash = |bytes: &[u8]| {
        Sha256::new()
            .chain_update(ctx.prefix)
            .chain_update(bytes)
            .finalize()
    };
    assert_eq!(
        ctx.one(4, addr, 6, ZERO),
        hash(&[a.as_slice(), &ZERO].concat())[..16]
    );
    addr.write(&mut a, 5, 0);
    assert_eq!(
        ctx.pair(5, addr, ZERO, ZERO),
        hash(&[a.as_slice(), &ZERO, &ZERO].concat())[..16]
    );
    let encoded = [
        &[0x21][..],
        &[2; 32],
        &7u32.to_be_bytes(),
        &8u32.to_be_bytes(),
    ]
    .concat();
    assert_eq!(ctx.encoding([2; 32]).eval(7, 8), hash(&encoded)[..16]);
}
