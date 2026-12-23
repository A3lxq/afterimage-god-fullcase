/*
 * memholder.c -- trimmed-down version of the Master-tier helper
 * process, for the capstone case. Holds two of this deployment's
 * flags (one in global/static data, one on the heap) plus one plain
 * clue string (the attacker's C2 IP address, NOT a flag itself --
 * it's what tells a player which pcap stream and which log line
 * actually matter among several decoys) in its own real memory,
 * long enough for the parent (generate_artifacts.py /
 * core_writer.py) to acquire a genuine snapshot via
 * /proc/<pid>/maps + /proc/<pid>/mem. See the Master-tier box's
 * memholder.c for the full design rationale (same synchronization
 * handshake, same reasoning for why this is a real acquisition and
 * not a kernel-coredump-pattern-dependent one).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static char global_cfg[64];
static volatile char sink;

static void read_exact(int fd, char *buf, size_t n) {
    size_t got = 0;
    while (got < n) {
        ssize_t r = read(fd, buf + got, n - got);
        if (r <= 0) _exit(1);
        got += (size_t)r;
    }
}

int main(int argc, char **argv) {
    if (argc != 6) {
        fprintf(stderr, "usage: %s flag_global flag_heap c2_ip_clue ready_fd sync_fd\n", argv[0]);
        return 2;
    }
    memset(global_cfg, 0, sizeof(global_cfg));
    strncpy(global_cfg, argv[1], sizeof(global_cfg) - 1);

    char *heap_flag = strdup(argv[2]);
    char *heap_clue = strdup(argv[3]);
    if (!heap_flag || !heap_clue) return 3;
    sink = heap_flag[0];
    sink = heap_clue[0];

    int ready_fd = atoi(argv[4]);
    int sync_fd = atoi(argv[5]);

    char ready_byte = 1;
    if (write(ready_fd, &ready_byte, 1) != 1) _exit(2);
    char ack;
    read_exact(sync_fd, &ack, 1);
    sink = global_cfg[0];
    return 0;
}
