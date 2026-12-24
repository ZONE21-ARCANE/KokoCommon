#include <KokoCommon/KokoEd25519.h>
#include <cstring>

namespace KokoCommon
{
namespace
{
// ============================================================================
// SHA-256 (FIPS 180-4) pour empreinte machine déterministe
// ============================================================================
inline uint32_t rotr32 (uint32_t x, uint32_t n) noexcept { return (x >> n) | (x << (32 - n)); }

std::array<uint8_t, 32> sha256Bytes (const uint8_t* data, size_t len) noexcept
{
    static constexpr uint32_t k[64] = {
        0x428a2f98u,0x71374491u,0xb5c0fbcfu,0xe9b5dba5u,0x3956c25bu,0x59f111f1u,0x923f82a4u,0xab1c5ed5u,
        0xd807aa98u,0x12835b01u,0x243185beu,0x550c7dc3u,0x72be5d74u,0x80deb1feu,0x9bdc06a7u,0xc19bf174u,
        0xe49b69c1u,0xefbe4786u,0x0fc19dc6u,0x240ca1ccu,0x2de92c6fu,0x4a7484aau,0x5cb0a9dcu,0x76f988dau,
        0x983e5152u,0xa831c66du,0xb00327c8u,0xbf597fc7u,0xc6e00bf3u,0xd5a79147u,0x06ca6351u,0x14292967u,
        0x27b70a85u,0x2e1b2138u,0x4d2c6dfcu,0x53380d13u,0x650a7354u,0x766a0abbu,0x81c2c92eu,0x92722c85u,
        0xa2bfe8a1u,0xa81a664bu,0xc24b8b70u,0xc76c51a3u,0xd192e819u,0xd6990624u,0xf40e3585u,0x106aa070u,
        0x19a4c116u,0x1e376c08u,0x2748774cu,0x34b0bcb5u,0x391c0cb3u,0x4ed8aa4au,0x5b9cca4fu,0x682e6ff3u,
        0x748f82eeu,0x78a5636fu,0x84c87814u,0x8cc70208u,0x90befffau,0xa4506cebu,0xbef9a3f7u,0xc67178f2u
    };
    uint32_t h[8] = {
        0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
        0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u
    };

    auto compress = [&] (const uint8_t block[64]) noexcept
    {
        uint32_t w[64];
        for (int i = 0; i < 16; ++i)
            w[i] = ((uint32_t) block[i * 4] << 24) | ((uint32_t) block[i * 4 + 1] << 16)
                 | ((uint32_t) block[i * 4 + 2] << 8) | (uint32_t) block[i * 4 + 3];
        for (int i = 16; i < 64; ++i)
        {
            const uint32_t s0 = rotr32 (w[i - 15], 7) ^ rotr32 (w[i - 15], 18) ^ (w[i - 15] >> 3);
            const uint32_t s1 = rotr32 (w[i - 2], 17) ^ rotr32 (w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }
        uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
        for (int i = 0; i < 64; ++i)
        {
            const uint32_t S1 = rotr32 (e, 6) ^ rotr32 (e, 11) ^ rotr32 (e, 25);
            const uint32_t ch = (e & f) ^ ((~e) & g);
            const uint32_t t1 = hh + S1 + ch + k[i] + w[i];
            const uint32_t S0 = rotr32 (a, 2) ^ rotr32 (a, 13) ^ rotr32 (a, 22);
            const uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            const uint32_t t2 = S0 + maj;
            hh = g; g = f; f = e; e = d + t1;
            d = c; c = b; b = a; a = t1 + t2;
        }
        h[0] += a; h[1] += b; h[2] += c; h[3] += d;
        h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
    };

    size_t offset = 0;
    while (offset + 64 <= len)
    {
        compress (data + offset);
        offset += 64;
    }
    uint8_t tail[128] = {};
    const size_t rem = len - offset;
    if (rem > 0)
        std::memcpy (tail, data + offset, rem);
    tail[rem] = 0x80;
    const size_t totalTail = (rem < 56) ? 64 : 128;
    const uint64_t bitLen = (uint64_t) len * 8ULL;
    for (int i = 0; i < 8; ++i)
        tail[totalTail - 8 + i] = (uint8_t) (bitLen >> (56 - 8 * i));
    compress (tail);
    if (totalTail == 128)
        compress (tail + 64);

    std::array<uint8_t, 32> out {};
    for (int i = 0; i < 8; ++i)
    {
        out[i * 4 + 0] = (uint8_t) (h[i] >> 24);
        out[i * 4 + 1] = (uint8_t) (h[i] >> 16);
        out[i * 4 + 2] = (uint8_t) (h[i] >> 8);
        out[i * 4 + 3] = (uint8_t) (h[i]);
    }
    return out;
}

// ============================================================================
// SHA-512 (FIPS 180-4) pour Ed25519
// ============================================================================
inline uint64_t rotr64 (uint64_t x, uint64_t n) noexcept { return (x >> n) | (x << (64 - n)); }

struct Sha512
{
    uint64_t h[8] = {
        0x6a09e667f3bcc908ULL, 0xbb67ae8584caa73bULL, 0x3c6ef372fe94f82bULL, 0xa54ff53a5f1d36f1ULL,
        0x510e527fade682d1ULL, 0x9b05688c2b3e6c1fULL, 0x1f83d9abfb41bd6bULL, 0x5be0cd19137e2179ULL
    };
    uint8_t buf[128] = {};
    size_t bufLen = 0;
    uint64_t totalLow = 0;
    uint64_t totalHigh = 0;

    void compress (const uint8_t block[128]) noexcept
    {
        static constexpr uint64_t k[80] = {
            0x428a2f98d728ae22ULL,0x7137449123ef65cdULL,0xb5c0fbcfec4d3b2fULL,0xe9b5dba58189dbbcULL,
            0x3956c25bf348b538ULL,0x59f111f1b605d019ULL,0x923f82a4af194f9bULL,0xab1c5ed5da6d8118ULL,
            0xd807aa98a3030242ULL,0x12835b0145706fbeULL,0x243185be4ee4b28cULL,0x550c7dc3d5ffb4e2ULL,
            0x72be5d74f27b896fULL,0x80deb1fe3b1696b1ULL,0x9bdc06a725c71235ULL,0xc19bf174cf692694ULL,
            0xe49b69c19ef14ad2ULL,0xefbe4786384f25e3ULL,0x0fc19dc68b8cd5b5ULL,0x240ca1cc77ac9c65ULL,
            0x2de92c6f592b0275ULL,0x4a7484aa6ea6e483ULL,0x5cb0a9dcbd41fbd4ULL,0x76f988da831153b5ULL,
            0x983e5152ee66dfabULL,0xa831c66d2db43210ULL,0xb00327c898fb213fULL,0xbf597fc7beef0ee4ULL,
            0xc6e00bf33da88fc2ULL,0xd5a79147930aa725ULL,0x06ca6351e003826fULL,0x142929670a0e6e70ULL,
            0x27b70a8546d22ffcULL,0x2e1b21385c26c926ULL,0x4d2c6dfc5ac42aedULL,0x53380d139d95b3dfULL,
            0x650a73548baf63deULL,0x766a0abb3c77b2a8ULL,0x81c2c92e47edaee6ULL,0x92722c851482353bULL,
            0xa2bfe8a14cf10364ULL,0xa81a664bbc423001ULL,0xc24b8b70d0f89791ULL,0xc76c51a30654be30ULL,
            0xd192e819d6ef5218ULL,0xd69906245565a910ULL,0xf40e35855771202aULL,0x106aa07032bbd1b8ULL,
            0x19a4c116b8d2d0c8ULL,0x1e376c085141ab53ULL,0x2748774cdf8eeb99ULL,0x34b0bcb5e19b48a8ULL,
            0x391c0cb3c5c95a63ULL,0x4ed8aa4ae3418acbULL,0x5b9cca4f7763e373ULL,0x682e6ff3d6b2b8a3ULL,
            0x748f82ee5defb2fcULL,0x78a5636f43172f60ULL,0x84c87814a1f0ab72ULL,0x8cc702081a6439ecULL,
            0x90befffa23631e28ULL,0xa4506cebde82bde9ULL,0xbef9a3f7b2c67915ULL,0xc67178f2e372532bULL,
            0xca273eceea26619cULL,0xd186b8c721c0c207ULL,0xeada7dd6cde0eb1eULL,0xf57d4f7fee6ed178ULL,
            0x06f067aa72176fbaULL,0x0a637dc5a2c898a6ULL,0x113f9804bef90daeULL,0x1b710b35131c471bULL,
            0x28db77f523047d84ULL,0x32caab7b40c72493ULL,0x3c9ebe0a15c9bebcULL,0x431d67c49c100d4cULL,
            0x4cc5d4becb3e42b6ULL,0x597f299cfc657e2aULL,0x5fcb6fab3ad6faecULL,0x6c44198c4a475817ULL
        };
        uint64_t w[80];
        for (int i = 0; i < 16; ++i)
            w[i] = ((uint64_t) block[i * 8 + 0] << 56) | ((uint64_t) block[i * 8 + 1] << 48)
                 | ((uint64_t) block[i * 8 + 2] << 40) | ((uint64_t) block[i * 8 + 3] << 32)
                 | ((uint64_t) block[i * 8 + 4] << 24) | ((uint64_t) block[i * 8 + 5] << 16)
                 | ((uint64_t) block[i * 8 + 6] << 8)  |  (uint64_t) block[i * 8 + 7];
        for (int i = 16; i < 80; ++i)
        {
            const uint64_t s0 = rotr64 (w[i - 15], 1) ^ rotr64 (w[i - 15], 8) ^ (w[i - 15] >> 7);
            const uint64_t s1 = rotr64 (w[i - 2], 19) ^ rotr64 (w[i - 2], 61) ^ (w[i - 2] >> 6);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }
        uint64_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
        for (int i = 0; i < 80; ++i)
        {
            const uint64_t S1 = rotr64 (e, 14) ^ rotr64 (e, 18) ^ rotr64 (e, 41);
            const uint64_t ch = (e & f) ^ ((~e) & g);
            const uint64_t t1 = hh + S1 + ch + k[i] + w[i];
            const uint64_t S0 = rotr64 (a, 28) ^ rotr64 (a, 34) ^ rotr64 (a, 39);
            const uint64_t maj = (a & b) ^ (a & c) ^ (b & c);
            const uint64_t t2 = S0 + maj;
            hh = g; g = f; f = e; e = d + t1;
            d = c; c = b; b = a; a = t1 + t2;
        }
        h[0] += a; h[1] += b; h[2] += c; h[3] += d;
        h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
    }

    void update (const uint8_t* data, size_t len) noexcept
    {
        const uint64_t bits = (uint64_t) len << 3;
        totalLow += bits;
        if (totalLow < bits) ++totalHigh;
        totalHigh += (uint64_t) len >> 61;

        size_t i = 0;
        if (bufLen > 0)
        {
            while (bufLen < 128 && i < len)
                buf[bufLen++] = data[i++];
            if (bufLen == 128)
            {
                compress (buf);
                bufLen = 0;
            }
        }
        while (i + 128 <= len)
        {
            compress (data + i);
            i += 128;
        }
        while (i < len)
            buf[bufLen++] = data[i++];
    }

    void finish (uint8_t out[64]) noexcept
    {
        buf[bufLen++] = 0x80;
        if (bufLen > 112)
        {
            std::memset (buf + bufLen, 0, 128 - bufLen);
            compress (buf);
            bufLen = 0;
        }
        std::memset (buf + bufLen, 0, 112 - bufLen);
        for (int i = 0; i < 8; ++i)
        {
            buf[112 + i] = (uint8_t) (totalHigh >> (56 - 8 * i));
            buf[120 + i] = (uint8_t) (totalLow  >> (56 - 8 * i));
        }
        compress (buf);
        for (int i = 0; i < 8; ++i)
            for (int j = 0; j < 8; ++j)
                out[i * 8 + j] = (uint8_t) (h[i] >> (56 - 8 * j));
    }
};

// ============================================================================
// Arithmétique de corps fini GF(2^255 - 19) en 16 membres 16-bit signés (TweetNaCl style)
// ============================================================================
using gf = int64_t[16];

constexpr gf kD  = { 0x78a3, 0x1359, 0x4dca, 0x75eb, 0xd8ab, 0x4141, 0x0a4d, 0x0070,
                     0xe898, 0x7779, 0x4079, 0x8cc7, 0xfe73, 0x2b6f, 0x6cee, 0x5203 };
constexpr gf kD2 = { 0xf159, 0x26b2, 0x9b94, 0xebd6, 0xb156, 0x8283, 0x149a, 0x00e0,
                     0xd130, 0xeef3, 0x80f2, 0x198e, 0xfce7, 0x56df, 0xd9dc, 0x2406 };
constexpr gf kX  = { 0xd51a, 0x8f25, 0x2d60, 0xc956, 0xa7b2, 0x9525, 0xc760, 0x692c,
                     0xdc5c, 0xfdd6, 0xe231, 0xc0a4, 0x53fe, 0xcd6e, 0x36d3, 0x2169 };
constexpr gf kY  = { 0x6658, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666,
                     0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666 };
constexpr gf kI  = { 0xa0b0, 0x4a0e, 0x1b27, 0xc4ee, 0xe478, 0xad2f, 0x1806, 0x2f43,
                     0xd7a7, 0x3dfb, 0x0099, 0x2b4d, 0xdf0b, 0x4fc1, 0x2480, 0x2b83 };

void set25519 (gf r, const gf a) noexcept { for (int i = 0; i < 16; ++i) r[i] = a[i]; }
void gfZero (gf r) noexcept { for (int i = 0; i < 16; ++i) r[i] = 0; }
void gfOne (gf r) noexcept { gfZero (r); r[0] = 1; }

void car25519 (gf o) noexcept
{
    for (int i = 0; i < 16; ++i)
    {
        o[i] += (1LL << 16);
        const int64_t c = o[i] >> 16;
        o[(i + 1) * (i < 15)] += c - 1 + 37 * (c - 1) * (i == 15);
        o[i] -= c << 16;
    }
}

void sel25519 (gf p, gf q, int b) noexcept
{
    const int64_t c = ~(b - 1);
    for (int i = 0; i < 16; ++i)
    {
        const int64_t t = c & (p[i] ^ q[i]);
        p[i] ^= t;
        q[i] ^= t;
    }
}

void pack25519 (uint8_t o[32], const gf n) noexcept
{
    gf m, t;
    for (int i = 0; i < 16; ++i) t[i] = n[i];
    car25519 (t);
    car25519 (t);
    car25519 (t);
    for (int j = 0; j < 2; ++j)
    {
        m[0] = t[0] - 0xffed;
        for (int i = 1; i < 15; ++i)
        {
            m[i] = t[i] - 0xffff - ((m[i - 1] >> 16) & 1);
            m[i - 1] &= 0xffff;
        }
        m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
        const int b = (int) ((m[15] >> 16) & 1);
        m[14] &= 0xffff;
        sel25519 (t, m, 1 - b);
    }
    for (int i = 0; i < 16; ++i)
    {
        o[2 * i]     = (uint8_t) (t[i] & 0xff);
        o[2 * i + 1] = (uint8_t) (t[i] >> 8);
    }
}

int neq25519 (const gf a, const gf b) noexcept
{
    uint8_t c[32], d[32];
    pack25519 (c, a);
    pack25519 (d, b);
    uint32_t diff = 0;
    for (int i = 0; i < 32; ++i) diff |= (uint32_t) (c[i] ^ d[i]);
    return (1 & ((diff - 1) >> 8)) - 1;
}

uint8_t par25519 (const gf a) noexcept
{
    uint8_t d[32];
    pack25519 (d, a);
    return (uint8_t) (d[0] & 1);
}

void unpack25519 (gf o, const uint8_t n[32]) noexcept
{
    for (int i = 0; i < 16; ++i)
        o[i] = (int64_t) n[2 * i] + ((int64_t) n[2 * i + 1] << 8);
    o[15] &= 0x7fff;
}

void A (gf o, const gf a, const gf b) noexcept { for (int i = 0; i < 16; ++i) o[i] = a[i] + b[i]; }
void Z (gf o, const gf a, const gf b) noexcept { for (int i = 0; i < 16; ++i) o[i] = a[i] - b[i]; }

void M (gf o, const gf a, const gf b) noexcept
{
    int64_t t[31] = {};
    for (int i = 0; i < 16; ++i)
        for (int j = 0; j < 16; ++j)
            t[i + j] += a[i] * b[j];
    for (int i = 0; i < 15; ++i)
        t[i] += 38 * t[i + 16];
    for (int i = 0; i < 16; ++i)
        o[i] = t[i];
    car25519 (o);
    car25519 (o);
}

void S (gf o, const gf a) noexcept { M (o, a, a); }

void inv25519 (gf o, const gf i) noexcept
{
    gf c;
    for (int a = 0; a < 16; ++a) c[a] = i[a];
    for (int a = 253; a >= 0; --a)
    {
        S (c, c);
        if (a != 2 && a != 4) M (c, c, i);
    }
    for (int a = 0; a < 16; ++a) o[a] = c[a];
}

void pow2523 (gf o, const gf i) noexcept
{
    gf c;
    for (int a = 0; a < 16; ++a) c[a] = i[a];
    for (int a = 250; a >= 0; --a)
    {
        S (c, c);
        if (a != 1) M (c, c, i);
    }
    for (int a = 0; a < 16; ++a) o[a] = c[a];
}

void addPoint (gf p[4], gf q[4]) noexcept
{
    gf a, b, c, d, t, e, f, g, h;
    Z (a, p[1], p[0]);
    Z (t, q[1], q[0]);
    M (a, a, t);
    A (b, p[0], p[1]);
    A (t, q[0], q[1]);
    M (b, b, t);
    M (c, p[3], q[3]);
    M (c, c, kD2);
    M (d, p[2], q[2]);
    A (d, d, d);
    Z (e, b, a);
    Z (f, d, c);
    A (g, d, c);
    A (h, b, a);
    M (p[0], e, f);
    M (p[1], h, g);
    M (p[2], g, f);
    M (p[3], e, h);
}

void cswap (gf p[4], gf q[4], uint8_t b) noexcept
{
    for (int i = 0; i < 4; ++i)
        sel25519 (p[i], q[i], b);
}

void packPoint (uint8_t r[32], gf p[4]) noexcept
{
    gf tx, ty, zi;
    inv25519 (zi, p[2]);
    M (tx, p[0], zi);
    M (ty, p[1], zi);
    pack25519 (r, ty);
    r[31] ^= (uint8_t) (par25519 (tx) << 7);
}

void scalarmult (gf p[4], gf q[4], const uint8_t s[32]) noexcept
{
    gfZero (p[0]); gfOne (p[1]); gfOne (p[2]); gfZero (p[3]);
    for (int i = 255; i >= 0; --i)
    {
        const uint8_t b = (uint8_t) ((s[i / 8] >> (i & 7)) & 1);
        cswap (p, q, b);
        addPoint (q, p);
        addPoint (p, p);
        cswap (p, q, b);
    }
}

void scalarbase (gf p[4], const uint8_t s[32]) noexcept
{
    gf q[4];
    set25519 (q[0], kX);
    set25519 (q[1], kY);
    gfOne (q[2]);
    M (q[3], kX, kY);
    scalarmult (p, q, s);
}

bool unpackNeg (gf r[4], const uint8_t p[32]) noexcept
{
    gf t, chk, num, den, den2, den4, den6;
    gfOne (r[2]);
    unpack25519 (r[1], p);
    S (num, r[1]);
    M (den, num, kD);
    gf one; gfOne (one);
    Z (num, num, r[2]);
    A (den, r[2], den);
    S (den2, den);
    S (den4, den2);
    M (den6, den4, den2);
    M (t, den6, num);
    M (t, t, den);
    pow2523 (t, t);
    M (t, t, num);
    M (t, t, den);
    M (t, t, den);
    M (r[0], t, den);
    S (chk, r[0]);
    M (chk, chk, den);
    if (neq25519 (chk, num))
        M (r[0], r[0], kI);
    S (chk, r[0]);
    M (chk, chk, den);
    if (neq25519 (chk, num))
        return false;
    if (par25519 (r[0]) == (p[31] >> 7))
    {
        gf zero; gfZero (zero);
        Z (r[0], zero, r[0]);
    }
    M (r[3], r[0], r[1]);
    return true;
}

void modL (uint8_t r[32], int64_t x[64]) noexcept
{
    static constexpr uint8_t L[32] = {
        0xed,0xd3,0xf5,0x5c,0x1a,0x63,0x12,0x58,0xd6,0x9c,0xf7,0xa2,0xde,0xf9,0xde,0x14,
        0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x10
    };
    for (int i = 63; i >= 32; --i)
    {
        int64_t carry = 0;
        for (int j = i - 32; j < i - 12; ++j)
        {
            x[j] += carry - 16 * x[i] * L[j - (i - 32)];
            carry = (x[j] + 128) >> 8;
            x[j] -= carry << 8;
        }
        x[i - 12] += carry;
        x[i] = 0;
    }
    int64_t carry = 0;
    for (int j = 0; j < 32; ++j)
    {
        x[j] += carry - (x[31] >> 4) * L[j];
        carry = x[j] >> 8;
        x[j] &= 255;
    }
    for (int j = 0; j < 32; ++j)
        x[j] -= carry * L[j];
    for (int i = 0; i < 32; ++i)
    {
        x[i + 1] += x[i] >> 8;
        r[i] = (uint8_t) (x[i] & 255);
    }
}

void reduce (uint8_t r[64]) noexcept
{
    int64_t x[64];
    for (int i = 0; i < 64; ++i) x[i] = (int64_t) r[i];
    for (int i = 0; i < 64; ++i) r[i] = 0;
    modL (r, x);
}

// Rejet canonique RFC 8032 : S doit être strictement inférieur à l'ordre L du groupe.
bool isCanonicalScalar (const uint8_t s[32]) noexcept
{
    static constexpr uint8_t L[32] = {
        0xed,0xd3,0xf5,0x5c,0x1a,0x63,0x12,0x58,0xd6,0x9c,0xf7,0xa2,0xde,0xf9,0xde,0x14,
        0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x10
    };
    for (int i = 31; i >= 0; --i)
    {
        if (s[i] < L[i]) return true;
        if (s[i] > L[i]) return false;
    }
    return false;
}
} // namespace

bool Ed25519::verify (const PublicKey& publicKey,
                      const uint8_t* message, size_t messageLen,
                      const Signature& signature) noexcept
{
    if (messageLen > 0 && message == nullptr)
        return false;
    if (! isCanonicalScalar (signature.data() + 32))
        return false;

    gf p[4], q[4];
    if (! unpackNeg (p, publicKey.data()))
        return false;

    uint8_t h[64];
    Sha512 sha;
    sha.update (signature.data(), 32);
    sha.update (publicKey.data(), 32);
    if (messageLen > 0)
        sha.update (message, messageLen);
    sha.finish (h);
    reduce (h);

    scalarmult (q, p, h);
    scalarbase (p, signature.data() + 32);
    addPoint (p, q);

    uint8_t t[32];
    packPoint (t, p);

    uint8_t diff = 0;
    for (int i = 0; i < 32; ++i)
        diff |= (uint8_t) (t[i] ^ signature[(size_t) i]);
    return diff == 0;
}

bool Ed25519::hexToBytes (std::string_view hex, uint8_t* out, size_t expectedBytes) noexcept
{
    if (hex.size() != expectedBytes * 2 || out == nullptr)
        return false;
    auto nibble = [] (char c) -> int
    {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
        if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
        return -1;
    };
    for (size_t i = 0; i < expectedBytes; ++i)
    {
        const int hi = nibble (hex[i * 2]);
        const int lo = nibble (hex[i * 2 + 1]);
        if (hi < 0 || lo < 0)
            return false;
        out[i] = (uint8_t) ((hi << 4) | lo);
    }
    return true;
}

std::string Ed25519::bytesToHex (const uint8_t* data, size_t len)
{
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve (len * 2);
    for (size_t i = 0; i < len; ++i)
    {
        out.push_back (kHex[(data[i] >> 4) & 0xf]);
        out.push_back (kHex[data[i] & 0xf]);
    }
    return out;
}

std::string Ed25519::sha256Hex (std::string_view data)
{
    const auto digest = sha256Bytes (reinterpret_cast<const uint8_t*> (data.data()), data.size());
    return bytesToHex (digest.data(), digest.size());
}
} // namespace KokoCommon
