// QV-RAM v1 OpenCL kernel — must match veylon-pow/src/ram.rs::hash bit for bit (tested).
// BLAKE3 keyed mode, single-block inputs only (40-byte seed input, 64-byte final input).
__constant uint IV[8] = {0x6A09E667u,0xBB67AE85u,0x3C6EF372u,0xA54FF53Au,0x510E527Fu,0x9B05688Cu,0x1F83D9ABu,0x5BE0CD19u};
__constant uchar PERM[16] = {2,6,3,10,7,0,4,13,1,11,12,5,9,14,15,8};

#define ROTR32(x,n) rotate((uint)(x), (uint)(32-(n)))
#define G(a,b,c,d,mx,my) { a=a+b+mx; d=ROTR32(d^a,16); c=c+d; b=ROTR32(b^c,12); a=a+b+my; d=ROTR32(d^a,8); c=c+d; b=ROTR32(b^c,7); }

// keyed BLAKE3 of one block (len <= 64), ROOT output block 0 -> out[16] words
void b3_single(const uint key[8], uint m[16], uint len, uint out[16]) {
    uint v[16];
    for (int i=0;i<8;i++) v[i]=key[i];
    v[8]=IV[0]; v[9]=IV[1]; v[10]=IV[2]; v[11]=IV[3];
    v[12]=0; v[13]=0; v[14]=len; v[15]=1u|2u|8u|16u; // CHUNK_START|CHUNK_END|ROOT|KEYED_HASH
    uint t[16];
    for (int r=0;r<7;r++) {
        G(v[0],v[4],v[8],v[12],m[0],m[1]); G(v[1],v[5],v[9],v[13],m[2],m[3]);
        G(v[2],v[6],v[10],v[14],m[4],m[5]); G(v[3],v[7],v[11],v[15],m[6],m[7]);
        G(v[0],v[5],v[10],v[15],m[8],m[9]); G(v[1],v[6],v[11],v[12],m[10],m[11]);
        G(v[2],v[7],v[8],v[13],m[12],m[13]); G(v[3],v[4],v[9],v[14],m[14],m[15]);
        for (int i=0;i<16;i++) t[i]=m[PERM[i]];
        for (int i=0;i<16;i++) m[i]=t[i];
    }
    for (int i=0;i<8;i++) { out[i]=v[i]^v[i+8]; out[i+8]=v[i+8]^key[i]; }
}

#define MULT 0x9E3779B97F4A7C15ul

__kernel void qvram(__global const ulong* dataset, ulong mask,
                    __global const ulong* state, ulong nstate, uint every, uint accesses,
                    __global const uint* pre_words /*8*/, __global const uint* keys /*16: hash key, final key*/,
                    ulong start_nonce, ulong target_hi, ulong target_lo,
                    __global ulong* found /*[0]=count,[1..]=nonces*/, __global uint* hashes_out, uint dump) {
    ulong nonce = start_nonce + get_global_id(0);
    uint hk[8], fk[8], m[16], o[16];
    for (int i=0;i<8;i++) { hk[i]=keys[i]; fk[i]=keys[8+i]; }
    for (int i=0;i<8;i++) m[i]=pre_words[i];
    m[8]=(uint)nonce; m[9]=(uint)(nonce>>32);
    for (int i=10;i<16;i++) m[i]=0;
    b3_single(hk, m, 40, o);
    ulong s[8], p[8];
    for (int i=0;i<8;i++) s[i] = (ulong)o[2*i] | ((ulong)o[2*i+1] << 32);
    for (uint k=0; k<accesses; k++) {
        ulong idx = (s[k&7] ^ rotate(s[(k+3)&7], (ulong)23)) & mask;
        __global const ulong* it = dataset + idx*8;
        for (int w=0;w<8;w++) p[w]=s[w];
        for (int w=0;w<8;w++) {
            ulong x = (p[w] ^ it[w] ^ rotate(p[(w+1)&7], (ulong)(64-17))) * (MULT|1ul);
            s[w] = rotate(x, (ulong)(29+w));
        }
        if (every>0 && nstate>0 && (k % every) == every-1) {
            ulong j = s[1] % nstate;
            __global const ulong* leaf = state + j*4;
            for (int w=0;w<4;w++) { ulong l=leaf[w]; s[w]^=l; s[w+4]=s[w+4]+rotate(l,(ulong)13); }
        }
    }
    for (int i=0;i<8;i++) { m[2*i]=(uint)s[i]; m[2*i+1]=(uint)(s[i]>>32); }
    b3_single(fk, m, 64, o);
    if (dump) { for (int i=0;i<8;i++) hashes_out[get_global_id(0)*8+i]=o[i]; }
    // first 16 bytes as big-endian u128 <= target
    ulong hi=0, lo=0;
    for (int i=0;i<2;i++) { uint w=o[i]; hi = (hi<<32) | ((w&0xffu)<<24 | (w&0xff00u)<<8 | (w>>8&0xff00u) | (w>>24)); }
    for (int i=2;i<4;i++) { uint w=o[i]; lo = (lo<<32) | ((w&0xffu)<<24 | (w&0xff00u)<<8 | (w>>8&0xff00u) | (w>>24)); }
    if (hi < target_hi || (hi == target_hi && lo <= target_lo)) {
        ulong n = atom_inc(&found[0]);
        if (n < 15) found[1+n] = nonce;
    }
}
