# CGGMP24 releases

## v0.7.0

First stable release of the CGGMP24 line of `paillier-zk`. It supersedes `v0.4` and the
`v0.7.0-alpha.*` pre-releases. Changes below are relative to `v0.4`.

* Proofs are updated to follow the latest CGGMP24 paper revision.
* Change big integer backend to be abstract, selectable between rug and num-bigint
* Security: enforce upper bounds on every untrusted integer received in $\Pi_\text{fac}$,
  $\Pi_\text{aff-g}$ and $\Pi_\text{enc-elg}$ proofs before performing exponentiation (prevents
  CPU-exhaustion DoS)
* Security: fix ambiguous hash encoding of integers: sign was not encoded (`+N` and `-N` had the
  same encoding), and zero was encoded differently by `rug` and `num-bigint` backends
* Security: $\Pi_\text{mod}$ validates `N` before sampling the challenge; previously, invalid `N`
  received from a malicious party could cause a panic or an infinite loop
* BREAKING: $\Pi_\text{mod}$ `Challenge`, `Proof` and `NiProof` are no longer generic over `const M:
  usize`; `m` is specified via new `SecurityParams { m }` argument accepted by `prove`, `verify` and
  `challenge`. `commit` and `challenge` return `Result`.
* BREAKING: update `fast-paillier` dep to `v0.4`
* perf: $\Pi_\text{mod}$ uses CRT; multiexp tables are built incrementally [#234]
* Update `generic-ec` to `v0.5` [#173]

[#173]: https://github.com/LFDT-Lockness/cggmp21/pull/173
[#234]: https://github.com/LFDT-Lockness/cggmp21/pull/234

# CGGMP21 releases

## v0.4.2
* Update links in the crate settings, update readme [#53]

[#53]: https://github.com/LFDT-Lockness/paillier-zk/pull/53

## v0.4.1
* Prettify code by using `#[udigest(as = ...)]` attribute [#51]

[#51]: https://github.com/LFDT-Lockness/paillier-zk/pull/51

## v0.4.0
* security fix: derive challenges for zero-knowledge proof unambiguously

## v0.3.0
* Update `generic-ec` dep to v0.3 [#48]

[#48]: https://github.com/LFDT-Lockness/paillier-zk/pull/48

## v0.2.0

All changes prior to this version were not documented
