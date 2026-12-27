# HQC reference source

The portable core is adapted from the public-domain [HQC team reference release v5.1.0](https://gitlab.com/pqc-hqc/hqc/-/tree/v5.1.0) at commit `06567ccbad10580d78dd7863b15d23f41076d57f`. See [LICENSE](./LICENSE).

The `.inc` bodies come from `src/ref` and the shared coding and symmetric hash files in `src/common`. Each parameter set compiles in a separate translation unit with private helper symbols. The NoxTLS adapter uses the library's SHA-3, SHAKE256, CTR-DRBG, and secure wipe. It allocates the largest scratch buffers through the NoxTLS allocator. It also removes debug dumps, uses a fixed-budget support sampler for key generation that preserves the reference output stream, and avoids SIMD headers, unaligned accesses, and 32-bit shifts in 64-bit masks.

The backend uses little-endian word layout. The vector suite checks the deterministic keygen, encapsulation, and decapsulation outputs against the pinned reference release.
