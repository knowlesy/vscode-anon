// Small, dependency-free deterministic hashing helpers.
//
// The anonymizer must be *deterministic within a tab session*: the same input
// token always maps to the same surrogate. A pure hash gives us that for free,
// without any external crypto dependency, and stays identical across runs.

/**
 * 32-bit FNV-1a hash. Returns an unsigned integer.
 * `salt` lets a single input produce several independent hash streams
 * (e.g. one per octet of a surrogate IP).
 */
export function fnv1a(input: string, salt = ''): number {
    const str = salt + input;
    let hash = 0x811c9dc5;
    for (let i = 0; i < str.length; i++) {
        hash ^= str.charCodeAt(i);
        // Math.imul keeps the multiplication within 32-bit space.
        hash = Math.imul(hash, 0x01000193);
    }
    return hash >>> 0;
}

/**
 * Produce `length` deterministic lowercase hex characters derived from `input`.
 */
export function hexDigest(input: string, length: number, salt = ''): string {
    let out = '';
    let round = 0;
    while (out.length < length) {
        out += fnv1a(input, `${salt}:${round}`).toString(16).padStart(8, '0');
        round++;
    }
    return out.slice(0, length);
}
