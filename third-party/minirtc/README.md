# NestLink MiniRTC adapter

The upstream source revision is the gitlink from CrossDesk v1.7.8-20261201.
The adapter builds inside that MiniRTC checkout and exports ABI 1 as a replaceable
Windows x64 DLL. Both peer types use an injected signaling sender. The native
peer uses MiniRTC/libnice and the browser peer uses MiniRTC/libdatachannel.
Neither path logs in to an upstream service. Browser sessions use a host offer.

The owner supplies verified NestLink device identities, session ID, role, allowed
channels, and a fresh ICE configuration issued by the selected management
deployment. The host always sends an SDP offer for a browser. The adapter emits
local SDP/candidates and accepts remote SDP only with its verified SHA-256
fingerprint. Native peers must negotiate protection for audio and application
data as well as video. The regular NestLink session owner is responsible for
path authorization, both endpoint proofs, consent, lease renewal, accounting,
and closing the transport when authority ends.

The pinned library supports UDP and TCP TURN. TLS-only TURN needs a different
eligible transport. File sessions register reliable streams without requesting
screen capture or input. Application-level responses determine transfer results.

## Building the DLL

The Windows release uses Xmake 3.1.1 and Python 3.11.9. To rebuild from the
corresponding source archive, extract it into a new folder, make an
`xmake-packages` directory in that folder and extract `xmake-packages.tar`
into it. Its sibling `minirtc` directory contains the staged source used by
the release. From `minirtc`, configure and build the replacement DLL:

```powershell
xmake f -p windows -a x64 -m release --USE_CUDA=false -y
xmake b -y nestlink_minirtc
xmake install -o ../install nestlink_minirtc
```

To start with Git checkouts, place `kunkundi/minirtc` and
`xmake-io/xmake-repo` in sibling directories named `upstream-minirtc`
and `xmake-packages`. Check out `revision` and `xmake_repo_revision`
from `UPSTREAM.json`, respectively. Run `python stage.py <upstream-minirtc-path>`
from this adapter directory once, then use the same build commands from the
staged checkout. The release workflow records and exercises the actual DLL.
Install the replacement beside the NestLink executable.

The adapter sources carry LGPL-3.0-only notices. The corresponding build source
includes the upstream source used in the build, the NestLink overlay and patches,
and the build recipes. Preserve all dependency notices, including licenses of
indirect Xmake packages. CUDA is disabled. Omit the unverified NVIDIA SDK samples
and optional interface/binary directories when distributing the corresponding source.

[Upstream license](https://github.com/kunkundi/minirtc/blob/eb20825de6b58335d9e5a14981efc252c6749dec/LICENSE)
and [third-party terms](https://github.com/kunkundi/minirtc/blob/eb20825de6b58335d9e5a14981efc252c6749dec/THIRD_PARTY_NOTICES.md).
