#include "common.h"

__attribute__((naked, used, noinline)) void alignment_return(void) {
    __asm__ volatile("ret");
}
__attribute__((naked, used, noinline)) void argument_loader(void) {
    __asm__ volatile("pop %rdi\nret");
}
__attribute__((noinline, used)) void restore_gate(uint64_t code) {
    if (code == 0x4255524151524553ULL) reveal_flag();
    else puts("[backup] restore token rejected");
}

__attribute__((noinline)) static void process_request(void) {
    char request[64];
    puts("[backup] Send restore request:");
    (void)read_exact(request, 104);
    puts("[backup] Request queued.");
}

int main(void) {
    start_ui();
    puts("ARCLIGHT BACKUP RESTORE SERVICE");
    printf("Build reference: %p\n", (void *)&main);
    puts("NX: enabled | position-independent image: enabled");
    puts("1. Process restore request\n2. Backup status\n3. Exit");
    printf("Selection: ");
    char choice[16] = {0};
    if (!fgets(choice, sizeof choice, stdin)) return 0;
    if (choice[0] == '1') process_request();
    else if (choice[0] == '2') puts("Snapshots: 14\nLast verification: clean\nRestore path: protected");
    else puts("Session closed.");
    return 0;
}
