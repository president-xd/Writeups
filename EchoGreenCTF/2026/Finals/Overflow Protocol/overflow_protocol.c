#include "common.h"

typedef struct {
    unsigned char records[64];
    uint32_t authorization;
} PacketState;

static uint16_t little_u16(const unsigned char *p) {
    return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

int main(void) {
    start_ui();
    PacketState state = {{0}, 0};
    unsigned char header[8];
    puts("INDUSTRIAL TELEMETRY PACKET INGESTOR");
    puts("Send one PCCP packet (8-byte header followed by its payload).");
    if (read_exact(header, sizeof header) != 1) return 0;
    if (memcmp(header, "PCCP", 4) != 0 || header[4] != 1) {
        puts("Packet rejected: invalid signature or type.");
        return 1;
    }
    unsigned int count = header[5];
    uint16_t payload_length = little_u16(header + 6);
    if (payload_length > 128) { puts("Packet rejected: payload limit exceeded."); return 1; }

    /* Intended integer-width bug: expected_size wraps to eight bits; the later
       copy still uses the full 16-bit payload_length. */
    uint8_t expected_size = (uint8_t)(count * 16u);
    if (payload_length < expected_size) { puts("Packet rejected: truncated record list."); return 1; }
    unsigned char payload[128] = {0};
    if (read_exact(payload, payload_length) != 1) { puts("Packet rejected: incomplete payload."); return 1; }
    memcpy(state.records, payload, payload_length);
    if (state.authorization == 0x50434321u) reveal_flag();
    else puts("Packet indexed; no recovery authorization present.");
    return 0;
}
