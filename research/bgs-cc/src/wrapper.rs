//! Experimental SHA-256 simple WOTS+ / Merkle hypertree around BGS-CC.
//! All seeds are public benchmark fixtures. Never supply wallet material.
use super::bottom::recover;
use super::hash::{Addr, Context, Digest32, Node, ZERO};
use super::profile::{Encoder, Profile};
use sha2::{Digest, Sha256};

pub fn sample(label: &[u8], id: u32) -> Digest32 {
    Sha256::new()
        .chain_update(b"quai-bgs-lab/v1/")
        .chain_update(label)
        .chain_update(id.to_be_bytes())
        .finalize()
        .into()
}

fn digits(p: Profile, msg: Node) -> Vec<usize> {
    let bits = p.w.ilog2() as usize;
    let mut result = Vec::with_capacity(p.wlen());
    for byte in msg {
        for j in (0..8 / bits).rev() {
            result.push(((byte as usize) >> (bits * j)) & (p.w - 1));
        }
    }
    let mut sum: usize = result.iter().map(|&d| p.w - 1 - d).sum();
    let n = result.len();
    result.resize(p.wlen(), 0);
    for x in result[n..].iter_mut().rev() {
        *x = sum % p.w;
        sum /= p.w;
    }
    assert_eq!(sum, 0);
    result
}

fn wots_pk(ctx: &Context, p: Profile, a: Addr, sk: Node) -> Node {
    let mut ends = [ZERO; 68];
    for (owner, end) in ends[..p.wlen()].iter_mut().enumerate() {
        let addr = Addr { owner, ..a };
        *end = ctx.chain(10, addr, ctx.one(9, addr, 0, sk), 0, p.w - 1);
    }
    ctx.compress_wots(a, &ends[..p.wlen()])
}

fn wots_sign(ctx: &Context, p: Profile, a: Addr, sk: Node, value: Node, output: &mut [Node]) {
    for (owner, digit) in digits(p, value).into_iter().enumerate() {
        let addr = Addr { owner, ..a };
        output[owner] = ctx.chain(10, addr, ctx.one(9, addr, 0, sk), 0, digit);
    }
}

fn wots_recover(ctx: &Context, p: Profile, a: Addr, value: Node, proof: &[Node]) -> Node {
    let mut ends = [ZERO; 68];
    for (owner, digit) in digits(p, value).into_iter().enumerate() {
        ends[owner] = ctx.chain(10, Addr { owner, ..a }, proof[owner], digit, p.w - 1);
    }
    ctx.compress_wots(a, &ends[..p.wlen()])
}

// A binary heap with the root at 1. 'start' is a globally aligned leaf offset,
// so a regenerated subtree receives the same addresses as the full tree.
fn tree(ctx: &Context, p: Profile, base: Addr, sk: Node, start: usize, height: usize) -> Vec<Node> {
    let n = 1 << height;
    assert_eq!(start % n, 0);
    let mut nodes = vec![ZERO; 2 * n];
    for i in 0..n {
        nodes[n + i] = wots_pk(
            ctx,
            p,
            Addr {
                pos: start + i,
                ..base
            },
            sk,
        );
    }
    for depth in 1..=height {
        let width = n >> depth;
        for i in 0..width {
            let j = width + i;
            nodes[j] = ctx.pair(
                12,
                Addr {
                    depth,
                    pos: (start >> depth) + i,
                    ..base
                },
                nodes[2 * j],
                nodes[2 * j + 1],
            );
        }
    }
    nodes
}

fn path(nodes: &[Node], pos: usize, proof: &mut [Node]) {
    let mut j = (1 << proof.len()) + pos;
    assert_eq!(nodes.len(), 2 << proof.len());
    for sibling in proof {
        *sibling = nodes[j ^ 1];
        j /= 2;
    }
}

pub struct Fixture {
    pub pk: Digest32,
    sk: Node,
    prf: Node,
    // Only public nodes. No chain secrets or stateful one-time indices.
    pub cache: Vec<Node>,
}

impl Fixture {
    pub fn generate(p: Profile, id: u32) -> Self {
        let seed = |tag: &[u8]| -> Node {
            sample(&[tag, &[p.suite]].concat(), id)[..16]
                .try_into()
                .unwrap()
        };
        let public = seed(b"pk");
        let ctx = Context::new(p.suite, public);
        let sk = seed(b"sk");
        let base = Addr {
            layer: p.heights.len() - 1,
            ..Addr::default()
        };
        let cache = tree(&ctx, p, base, sk, 0, p.top());
        let mut pk = [0; 32];
        pk[..16].copy_from_slice(&public);
        pk[16..].copy_from_slice(&cache[1]);
        Self {
            pk,
            sk,
            prf: seed(b"prf"),
            cache,
        }
    }
    // Discard the bottom 'cut' levels. At cut == height, retain only the key.
    pub fn prune(&mut self, p: Profile, cut: usize) {
        let words = if cut == p.top() {
            0
        } else {
            2 << (p.top() - cut)
        };
        assert!(words <= self.cache.len());
        self.cache.truncate(words);
        self.cache.shrink_to_fit();
    }

    pub fn sign(&self, enc: &Encoder, msg: &Digest32) -> Option<Vec<u8>> {
        let p = enc.p;
        let ctx = Context::new(p.suite, self.pk[..16].try_into().unwrap());
        let nonce = ctx.nonce(self.prf, msg);
        let mut h = ctx.encoding(ctx.message(nonce, self.pk[16..].try_into().unwrap(), msg));
        let (ctr, selection) =
            (0..=u32::MAX).find_map(|ctr| enc.decode(&mut h, ctr).map(|s| (ctr, s)))?;
        let mut words = vec![ZERO; (p.size() - 20) / 16];
        let (bottom, mut rest) = words.split_at_mut(p.k * p.bottom_words());
        let mut value = selection.regenerate(enc, &ctx, self.sk, bottom);
        let mut index = selection.index;
        for (layer, &height) in p.heights.iter().enumerate() {
            let pos = (index as usize) & ((1 << height) - 1);
            index >>= height;
            let base = Addr {
                index,
                layer,
                ..Addr::default()
            };
            let (sig, tail) = rest.split_at_mut(p.wlen());
            let (auth, tail) = tail.split_at_mut(height);
            rest = tail;
            wots_sign(&ctx, p, Addr { pos, ..base }, self.sk, value, sig);
            if layer + 1 == p.heights.len() && !self.cache.is_empty() {
                let cut = height + 1 - self.cache.len().ilog2() as usize;
                if cut > 0 {
                    let offset = (pos >> cut) << cut;
                    let subtree = tree(&ctx, p, base, self.sk, offset, cut);
                    assert_eq!(subtree[1], self.cache[(1 << (height - cut)) + (pos >> cut)]);
                    path(&subtree, pos - offset, &mut auth[..cut]);
                }
                path(&self.cache, pos >> cut, &mut auth[cut..]);
                value = self.cache[1];
            } else {
                let nodes = tree(&ctx, p, base, self.sk, 0, height);
                path(&nodes, pos, auth);
                value = nodes[1];
            }
        }
        assert!(rest.is_empty() && index == 0 && value == self.pk[16..]);
        let mut sig = Vec::with_capacity(p.size());
        sig.extend_from_slice(&nonce);
        sig.extend_from_slice(&ctr.to_be_bytes());
        sig.extend_from_slice(words.as_flattened());
        Some(sig)
    }
}

pub fn verify(enc: &Encoder, pk: &Digest32, msg: &Digest32, sig: &[u8]) -> bool {
    let p = enc.p;
    if sig.len() != p.size() {
        return false;
    }
    let ctx = Context::new(p.suite, pk[..16].try_into().unwrap());
    let mut h = ctx.encoding(ctx.message(
        sig[..16].try_into().unwrap(),
        pk[16..].try_into().unwrap(),
        msg,
    ));
    let ctr = u32::from_be_bytes(sig[16..20].try_into().unwrap());
    let Some(selection) = enc.decode(&mut h, ctr) else {
        return false;
    };
    let (words, tail) = sig[20..].as_chunks::<16>();
    if !tail.is_empty() {
        return false;
    }
    let (bottom, mut rest) = words.split_at(p.k * p.bottom_words());
    let mut value = selection.recover(enc, &ctx, bottom);
    let mut index = selection.index;
    for (layer, &height) in p.heights.iter().enumerate() {
        let pos = (index as usize) & ((1 << height) - 1);
        index >>= height;
        let base = Addr {
            index,
            layer,
            ..Addr::default()
        };
        let (wots, tail) = rest.split_at(p.wlen());
        let (auth, tail) = tail.split_at(height);
        rest = tail;
        value = wots_recover(&ctx, p, Addr { pos, ..base }, value, wots);
        value = recover(&ctx, 12, base, pos, value, auth);
    }
    index == 0 && rest.is_empty() && value == pk[16..]
}
