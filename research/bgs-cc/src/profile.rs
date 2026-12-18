//! Fixed research profiles. Heights run from the bottom to the root.
//! The first three are Tables 4–5 in ePrint 2026/2502. The other bottom
//! parameters are from BlockstreamResearch/SPHINCS-Parameters, q24_sets.csv.
use num_bigint::BigUint;
use num_traits::One;

#[derive(Debug, Clone, Copy)]
pub struct Profile {
    pub name: &'static str,
    pub suite: u8,
    pub heights: &'static [usize],
    pub w: usize,
    pub k: usize,
    pub r: usize,
    pub b: usize,
    pub u: usize,
    pub c: &'static [usize],
    pub e: usize,
    pub delta: u32,
}

pub const PROFILES: &[Profile] = &[
    Profile {
        name: "128-24",
        suite: 1,
        heights: &[22],
        w: 4,
        k: 1,
        r: 5,
        b: 5,
        u: 3,
        c: &[4; 8],
        e: 12,
        delta: 82,
    },
    Profile {
        name: "128s",
        suite: 2,
        heights: &[9; 7],
        w: 16,
        k: 1,
        r: 10,
        b: 0,
        u: 3,
        c: &[3, 3, 3, 3, 3, 6],
        e: 8,
        delta: 19 << 14,
    },
    Profile {
        name: "128f",
        suite: 3,
        heights: &[3; 22],
        w: 16,
        k: 7,
        r: 5,
        b: 1,
        u: 2,
        c: &[1, 1, 2],
        e: 2,
        delta: 7 << 21,
    },
    // CSV lines 16666 and 18986
    Profile {
        name: "tree18",
        suite: 4,
        heights: &[18],
        w: 16,
        k: 1,
        r: 11,
        b: 3,
        u: 4,
        c: &[2, 3, 4, 4, 4, 4],
        e: 9,
        delta: 41216,
    },
    Profile {
        name: "tree19",
        suite: 5,
        heights: &[19],
        w: 16,
        k: 1,
        r: 7,
        b: 1,
        u: 5,
        c: &[2, 3, 4, 4, 4, 4, 4, 3],
        e: 11,
        delta: 22528,
    },
    // CSV lines 22371, 28534, 28269 and 18957
    SPLIT20,
    Profile {
        name: "short22",
        suite: 7,
        heights: &[8, 7, 7],
        w: 16,
        k: 1,
        r: 11,
        b: 0,
        u: 0,
        c: &[2, 4, 4, 4, 4, 5],
        e: 10,
        delta: 671744,
    },
    Profile {
        name: "split22",
        suite: 8,
        heights: &[11, 11],
        w: 16,
        k: 1,
        r: 7,
        b: 1,
        u: 6,
        c: &[3, 4, 4, 5, 4, 4, 4],
        e: 11,
        delta: 41984,
    },
    Profile {
        name: "wide19",
        suite: 9,
        heights: &[9, 10],
        w: 256,
        k: 1,
        r: 7,
        b: 1,
        u: 4,
        c: &[2, 4, 4, 4, 5, 4, 4, 4],
        e: 13,
        delta: 17920,
    },
    Profile {
        name: "skew20",
        suite: 10,
        heights: &[7, 13],
        ..SPLIT20
    },
];

const SPLIT20: Profile = Profile {
    name: "split20",
    suite: 6,
    heights: &[10, 10],
    w: 16,
    k: 1,
    r: 9,
    b: 0,
    u: 4,
    c: &[2, 4, 4, 4, 4, 4, 5],
    e: 11,
    delta: 136192,
};

impl Profile {
    pub fn h(self) -> usize {
        self.heights.iter().sum()
    }
    pub fn l(self) -> usize {
        self.c.len() - 1
    }
    pub fn wlen(self) -> usize {
        match self.w {
            4 => 68,
            16 => 35,
            256 => 18,
            _ => unreachable!(),
        }
    }
    pub fn bottom_words(self) -> usize {
        self.b + self.u + self.r * self.c.len()
    }
    pub fn size(self) -> usize {
        20 + 16 * (self.k * self.bottom_words() + self.heights.len() * self.wlen() + self.h())
    }
    pub fn top(self) -> usize {
        *self.heights.last().unwrap()
    }
}

pub struct Encoder {
    pub p: Profile,
    pub n: u64,
    pub space: BigUint,
    pub width: usize,
    pub blocks: usize,
    counts: Vec<Vec<u64>>,
}

impl Encoder {
    pub fn new(p: Profile) -> Self {
        assert!(p.h() <= 66 && p.k <= 64 && p.l() <= 8 && p.top() <= 22);
        let mut counts = vec![vec![0u64; p.e + 1]; p.c.len() + 1];
        counts[p.c.len()][0] = 1;
        for i in (0..p.c.len()).rev() {
            for sum in 0..=p.e {
                counts[i][sum] = (0..=p.c[i].min(sum)).map(|v| counts[i + 1][sum - v]).sum();
            }
        }
        let n = counts[0][p.e];
        let unit = (BigUint::from(n) << p.l()).pow(p.r as u32) << (p.u + p.b);
        let space = unit.pow(p.k as u32);
        let width = (&space - BigUint::one()).bits() as usize;
        let blocks = (32 + p.h() + width).div_ceil(128);
        Self {
            p,
            n,
            space,
            width,
            blocks,
            counts,
        }
    }
    pub fn unrank(&self, mut rank: u64) -> Vec<usize> {
        assert!(rank < self.n);
        let mut total = self.p.e;
        let mut digits = Vec::with_capacity(self.p.c.len());
        for (i, &cap) in self.p.c.iter().enumerate() {
            for v in 0..=cap.min(total) {
                let size = self.counts[i + 1][total - v];
                if rank < size {
                    digits.push(v);
                    total -= v;
                    break;
                }
                rank -= size;
            }
        }
        assert_eq!(total, 0);
        digits
    }
}
