# Overflow Protocol

**Category:** Pwn | **Score:** 350 | **Type:** DynamicContainer

An industrial telemetry parser accepts documented PCCP packets and reports validation errors. Review the packet specification and captured examples. Participant binary: overflow_protocol, a Linux x86-64 ELF. Analyze the executable using standard Linux tools; source is not included in the participant package. Connect using the TCP instance endpoint provided by BURAQ. The local organizer Compose mapping is 127.0.0.1:8205, but the competition endpoint may differ. Send a validly framed record packet that reaches the recovery authorization state.

**Difficulty:** medium

**Files / service:** Start the per-team challenge instance from this page.

Flag format: `PCC{64 uppercase hexadecimal characters}`
