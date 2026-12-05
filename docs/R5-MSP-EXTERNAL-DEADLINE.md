# R5.25 — Bounded private client I/O

Founder: Maher Daoud-Brikci. MIT.

Parent e4508e972df2f4e49335eb585ae101d1c0b7b523. Local focused tests: 8/8 in 0.416 s. Command: PYTHONPATH=tests:. PYTHONDONTWRITEBYTECODE=1 python -m unittest test_msp_external_deadline -v. Full R5.24 suite timed out during the NSS laboratory tests; no full R5.24 or R5.25 qualification claimed.

An opt-in client owns a connected socket, uses nonblocking I/O, a monotonic per-exchange deadline (2 seconds by default; constructor accepts up to 30 seconds), bounded frames and R5.24 authenticated messages. Concurrent requests are refused before sending. An uncertain exchange closes the session permanently; no retry or reconnection. Tests exercise socketpair exchange with the persistent service in a thread, stalled peer, partial frame, forged and malformed responses, closed peer, contention and constructor bounds.

Trust assumptions: a trusted caller provisions a fresh session and dedicated channel key via a private socket, does not mutate internal configuration or supply unbounded local inputs, and exclusively owns the socket. Deadlines bound client I/O, not process scheduling, server execution, or remote commit. A timeout never proves an operation was not committed. Server deadlines, separate OS identity, production launcher, transport confidentiality, protected external key custody and hardware anti-rollback are not established. Alpha 12 release unchanged.
