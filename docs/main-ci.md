# Main CI and PowerEdge releases

The upstream repository is `VinnyBitties/CS-4398-Project`. Main CI runs **Test and package** against the proposed merge commit on a PR and the pushed commit on main. Only a successful upstream push may retain and attest the tested archive. The initial merge has production promotion disabled.

## Baseline

The reconciled source uses upstream main `dc78910`, CI from PR #57 (`522f3e6`), and the runtime and test sources from `cc0c07f` through `ee93a6a`. PR #55 at `dcec895` contains additional application, dashboard and controller work. Its analyzer workflow supplies the pinned historical consumer checkouts. It remains a separate review. Training data and saved user or research records are outside the candidate.

The ordinary public landing is the seven-file `landing-330fca3f0f3b-0c69c5158c52` overlay. Public layout is `frontend-7397100aa764-65add89e9362`. The verified Git source for those read-only mounts is in `frontend/landing/` and `frontend/layout/`. Change the public landing text in **frontend/landing/index.html**. The versioned dashboard client and other dashboard assets currently come from the app behind the overlay. The same-host private team-preview environment has its own listener and database.

The active production release is `pending-bbdc239052772006`, archive SHA-256 `ce15bea2f24997404fd1cc4219bb871803035c50229777d0b1cb469b62834772`. Running image IDs are `sha256:7d25986bce637acf1222234b5cde8e1e20f4fa578907f7c190fb9e68ded7016c` for the app and `sha256:d23160398247368b6f9685ac101e51ce6f11f960a4ac0a73b9522dcc0e3cb86b` for the parser. Their revision label is the older `0b40e79` base with a sealed patch. Of 104 integrated package paths, 88 existed in the sealed source. Of those, 25 differed after line-ending normalization. The integrated application is a candidate for separate qualification. Keep the accepted images and runtime configuration selected for a frontend promotion.

## Build and provenance

`ci/release.py build COMMIT candidate.tar` reads regular, explicitly listed blobs from Git. `ci/release.py verify COMMIT candidate.tar --extract DIR` checks archive membership and every byte against Git before creating a fresh directory. Use only this extracted directory as the Docker build context. The checkout's root Docker ignore file excludes the entire checkout. Offline parser, app and browser tests use disposable data. The package browser checks exercise both the integrated application and the public landing overlays, including the Google entry point.

`ci/fetch-candidate.py /var/lib/cfd-staging/candidates` retrieves the successful current upstream main push, validates GitHub's signed workflow provenance, computes the archive digest, and rechecks main under a host lock. It requires a host-owned read-only GitHub identity for Actions, contents, and attestations. Forks and PR runners receive no deployment credentials. The fetcher alone cannot select a production release.

Use the existing signed qualification, backups and rollback for backend, parser, database, controller and ingress changes. The current qualification individually pins the public landing and layout files, their read-only mounts and the proxy configuration. Never edit or repoint those selected files in place. Activation of a new serving arrangement requires a signed ingress transition. A fresh Windows qualification requires isolated staging controller capacity and a staging client identity. Saved replays do not meet that requirement.

Upstream branch protection should require one independent PR approval and the GitHub Actions **Test and package** check, with the branch up to date and no bypass actors. After the bootstrap merge, verify the exact push run and attestation for the new main SHA before enabling the production consumer.
