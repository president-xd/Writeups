# Return to Sender

**Category:** Pwn | **Score:** 400 | **Type:** DynamicContainer

A hardened backup restore service provides a build reference and accepts one restore request per session. Analyze its protections and request processing. Participant binary: return_to_sender, a Linux x86-64 ELF. Analyze the executable using standard Linux tools; source is not included in the participant package. Connect using the TCP instance endpoint provided by BURAQ. The local organizer Compose mapping is 127.0.0.1:8206, but the competition endpoint may differ. Reach the restricted restore gate using code already present in the executable.

**Difficulty:** medium-hard

**Files / service:** Start the per-team challenge instance from this page.

Flag format: `PCC{64 uppercase hexadecimal characters}`
