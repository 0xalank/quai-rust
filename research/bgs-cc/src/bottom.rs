//! BGS-CC, ePrint 2026/2502, Algorithms 1–3. Trusted, fixed suites only.
use super::hash::{Addr, Context, Counter, Node, ZERO};
use super::profile::Encoder;
use num_bigint::BigUint;
use num_traits::{One, ToPrimitive};

struct Layer {
    owner: usize,
    slot: usize,
    e: Vec<usize>,
}
struct Route {
    bucket: usize,
    layers: Vec<Layer>,
}
pub struct Selection {
    pub index: u128,
    routes: Vec<Route>,
}

fn pop(z: &mut BigUint, radix: u64) -> usize {
    let digit = (&*z % radix).to_usize().unwrap();
    *z /= radix;
    digit
}

impl Encoder {
    pub fn decode(&self, h: &mut Counter<'_>, ctr: u32) -> Option<Selection> {
        let first = h.eval(ctr, 0);
        if u32::from_be_bytes(first[..4].try_into().unwrap()) >= self.p.delta {
            return None;
        }
        let mut bytes = Vec::with_capacity(self.blocks * 16);
        bytes.extend_from_slice(&first[4..]);
        for alpha in 1..self.blocks {
            bytes.extend_from_slice(&h.eval(ctr, alpha as u32));
        }
        let p = self.p;
        let bits = BigUint::from_bytes_be(&bytes) >> (bytes.len() * 8 - p.h() - self.width);
        let index = (&bits >> self.width).to_u128().unwrap();
        let mut z = bits & ((BigUint::one() << self.width) - 1u8);
        if z >= self.space {
            return None;
        }
        let mut routes = Vec::with_capacity(p.k);
        for _ in 0..p.k {
            let mut layers = Vec::with_capacity(p.r);
            for _ in 0..p.r {
                let rank = pop(&mut z, self.n);
                let slot = pop(&mut z, 1 << p.l());
                layers.push(Layer {
                    owner: 0,
                    slot,
                    e: self.unrank(rank as u64),
                });
            }
            layers.reverse();
            let mut owner = pop(&mut z, 1 << p.u);
            for layer in &mut layers {
                layer.owner = owner;
                owner = layer.slot;
            }
            routes.push(Route {
                bucket: pop(&mut z, 1 << p.b),
                layers,
            });
        }
        routes.reverse();
        Some(Selection { index, routes })
    }
}

pub fn ordered(ctx: &Context, role: u8, a: Addr, pos: usize, value: Node, sibling: Node) -> Node {
    if pos & 1 == 0 {
        ctx.pair(role, a, value, sibling)
    } else {
        ctx.pair(role, a, sibling, value)
    }
}

pub fn recover(
    ctx: &Context,
    role: u8,
    base: Addr,
    mut pos: usize,
    mut value: Node,
    proof: &[Node],
) -> Node {
    for (j, &sibling) in proof.iter().enumerate() {
        value = ordered(
            ctx,
            role,
            Addr {
                depth: j + 1,
                pos: pos / 2,
                ..base
            },
            pos,
            value,
            sibling,
        );
        pos /= 2;
    }
    value
}

// Rows are compacted in place. Extract the sibling before moving the parents.
fn merkle(
    ctx: &Context,
    role: u8,
    base: Addr,
    row: &mut [Node],
    mut pos: usize,
    proof: &mut [Node],
) -> Node {
    let mut n = row.len();
    for (j, sibling) in proof.iter_mut().enumerate() {
        *sibling = row[pos ^ 1];
        pos /= 2;
        n /= 2;
        for v in 0..n {
            row[v] = ctx.pair(
                role,
                Addr {
                    depth: j + 1,
                    pos: v,
                    ..base
                },
                row[v * 2],
                row[v * 2 + 1],
            );
        }
    }
    row[0]
}

fn reduce(ctx: &Context, index: u128, roots: &[Node], lo: usize, hi: usize) -> Node {
    if hi == lo + 1 {
        return roots[lo];
    }
    let mid = (lo + hi) / 2;
    ctx.pair(
        8,
        Addr {
            index,
            owner: lo,
            pos: hi,
            ..Addr::default()
        },
        reduce(ctx, index, roots, lo, mid),
        reduce(ctx, index, roots, mid, hi),
    )
}

fn finish_guard(ctx: &Context, a: Addr, cap: usize, guard: Node, next: Option<Node>) -> Node {
    match next {
        None => ctx.one(2, a, cap, guard),
        Some(child) => ctx.pair(3, a, guard, child),
    }
}

fn open(
    ctx: &Context,
    role: u8,
    a: Addr,
    value: Node,
    cap: usize,
    opening: Option<(usize, &mut Node)>,
) -> Node {
    if let Some((remaining, slot)) = opening {
        *slot = ctx.chain(role, a, value, 0, cap - remaining);
        ctx.chain(role, a, *slot, cap - remaining, cap)
    } else {
        ctx.chain(role, a, value, 0, cap)
    }
}

impl Selection {
    pub fn regenerate(&self, enc: &Encoder, ctx: &Context, sk: Node, proof: &mut [Node]) -> Node {
        let p = enc.p;
        let l = p.l();
        let slots = 1 << l;
        let owners = 1 << p.u;
        let mut buckets = vec![ZERO; 1 << p.b];
        let mut roots = Vec::with_capacity(p.k);
        let mut row = vec![ZERO; slots];
        let mut curr = vec![ZERO; owners.max(slots)];
        let mut next = curr.clone();
        for (coord, route) in self.routes.iter().enumerate() {
            let base = Addr {
                index: self.index,
                coord,
                ..Addr::default()
            };
            let out = &mut proof[coord * p.bottom_words()..][..p.bottom_words()];
            let (bp, rest) = out.split_at_mut(p.b);
            let (op, openings) = rest.split_at_mut(p.u);
            for (bucket, root) in buckets.iter_mut().enumerate() {
                let selected = bucket == route.bucket;
                let base = Addr { bucket, ..base };
                for i in (0..p.r).rev() {
                    let layer = &route.layers[i];
                    let rec = &mut openings[i * (l + 1)..][..l + 1];
                    let n = if i == 0 { owners } else { slots };
                    for (owner, dst) in curr[..n].iter_mut().enumerate() {
                        let active = selected && owner == layer.owner;
                        let a = Addr {
                            layer: i,
                            owner,
                            ..base
                        };
                        for (pos, item) in row.iter_mut().enumerate() {
                            let guard_addr = Addr { pos, ..a };
                            let src = ctx.one(1, guard_addr, 0, sk);
                            let save =
                                (active && pos == layer.slot).then_some((layer.e[l], &mut rec[0]));
                            let guard = open(ctx, 2, guard_addr, src, p.c[l], save);
                            let successor = (i + 1 < p.r).then(|| next[pos]);
                            *item = finish_guard(ctx, guard_addr, p.c[l], guard, successor);
                        }
                        for depth in (0..l).rev() {
                            let sibling = (layer.slot >> (l - depth - 1)) ^ 1;
                            let a = Addr { depth, ..a };
                            for pos in 0..1 << depth {
                                let mut ends = [ZERO; 2];
                                for (side, end) in ends.iter_mut().enumerate() {
                                    let child = 2 * pos + side;
                                    let save = (active && child == sibling)
                                        .then_some((layer.e[depth], &mut rec[depth + 1]));
                                    *end = open(
                                        ctx,
                                        4,
                                        Addr { pos: child, ..a },
                                        row[child],
                                        p.c[depth],
                                        save,
                                    );
                                }
                                row[pos] = ctx.pair(5, Addr { pos, ..a }, ends[0], ends[1]);
                            }
                        }
                        *dst = row[0];
                    }
                    std::mem::swap(&mut curr, &mut next);
                }
                // Non-selected buckets contribute roots but never overwrite the signature.
                let mut discard = [ZERO; 8];
                let path = if selected {
                    &mut *op
                } else {
                    &mut discard[..p.u]
                };
                *root = merkle(
                    ctx,
                    6,
                    base,
                    &mut next[..owners],
                    route.layers[0].owner,
                    path,
                );
            }
            roots.push(merkle(ctx, 7, base, &mut buckets, route.bucket, bp));
        }
        reduce(ctx, self.index, &roots, 0, p.k)
    }

    pub fn recover(&self, enc: &Encoder, ctx: &Context, proof: &[Node]) -> Node {
        let p = enc.p;
        let l = p.l();
        let mut roots = Vec::with_capacity(p.k);
        for (coord, route) in self.routes.iter().enumerate() {
            let block = &proof[coord * p.bottom_words()..][..p.bottom_words()];
            let (bp, rest) = block.split_at(p.b);
            let (op, rec) = rest.split_at(p.u);
            let base = Addr {
                index: self.index,
                coord,
                ..Addr::default()
            };
            let bucket = Addr {
                bucket: route.bucket,
                ..base
            };
            let mut next = None;
            for (i, layer) in route.layers.iter().enumerate().rev() {
                let a = Addr {
                    layer: i,
                    owner: layer.owner,
                    ..bucket
                };
                let record = &rec[i * (l + 1)..][..l + 1];
                let mut pos = layer.slot;
                let guard_addr = Addr { pos, ..a };
                let guard = ctx.chain(2, guard_addr, record[0], p.c[l] - layer.e[l], p.c[l]);
                let mut value = finish_guard(ctx, guard_addr, p.c[l], guard, next);
                for depth in (0..l).rev() {
                    let cap = p.c[depth];
                    let a = Addr { depth, ..a };
                    let left = ctx.chain(4, Addr { pos, ..a }, value, 0, cap);
                    let other = ctx.chain(
                        4,
                        Addr { pos: pos ^ 1, ..a },
                        record[depth + 1],
                        cap - layer.e[depth],
                        cap,
                    );
                    value = ordered(ctx, 5, Addr { pos: pos / 2, ..a }, pos, left, other);
                    pos /= 2;
                }
                next = Some(value);
            }
            let value = recover(ctx, 6, bucket, route.layers[0].owner, next.unwrap(), op);
            roots.push(recover(ctx, 7, base, route.bucket, value, bp));
        }
        reduce(ctx, self.index, &roots, 0, p.k)
    }
}
