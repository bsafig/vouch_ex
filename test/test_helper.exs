ExUnit.start()

# Network-dependent tests (real TLS handshakes, DNS, etc.) are tagged :network
# and excluded by default. Run them with:  mix test --include network
ExUnit.configure(exclude: [:network])
