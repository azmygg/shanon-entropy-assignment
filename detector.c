#include "detector.h"

#include <dirent.h>
#include <fcntl.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define SAMPLE_SIZE (1024 * 1024)   /* 1 MiB */

double shannon_entropy(const uint8_t *buf, size_t len)
{
    if (buf == NULL || len == 0)
        return 0.0;

    /* 1. Count how often each byte value appears. */
    size_t count[256] = {0};
    for (size_t i = 0; i < len; i++)
        count[buf[i]]++;

    /* 2. H = -sum(p * log2(p)) */
    double h = 0.0;
    for (int b = 0; b < 256; b++) {
        if (count[b] == 0)
            continue;               /* log2(0) is undefined */
        double p = (double)count[b] / (double)len;
        h -= p * log2(p);
    }
    return h;
}

int looks_encrypted(const char *path, double threshold)
{
    if (path == NULL)
        return -1;

    /* O_NOFOLLOW: fail on symlinks. O_NONBLOCK: don't hang on a FIFO. */
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0)
        return -1;

    /* Check the opened file itself, and accept regular files only. */
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return -1;
    }

    uint8_t *buf = malloc(SAMPLE_SIZE);
    if (buf == NULL) {
        close(fd);
        return -1;
    }

    /* read() may return fewer bytes than asked, so loop. */
    size_t len = 0;
    while (len < SAMPLE_SIZE) {
        ssize_t n = read(fd, buf + len, SAMPLE_SIZE - len);
        if (n < 0) {
            free(buf);
            close(fd);
            return -1;
        }
        if (n == 0)
            break;                  /* end of file */
        len += (size_t)n;
    }
    close(fd);

    int result = len > 0 && shannon_entropy(buf, len) >= threshold;
    free(buf);
    return result;
}

size_t scan_dir(const char *dir, double threshold,
                char **flagged, size_t max)
{
    if (dir == NULL || flagged == NULL || max == 0)
        return 0;

    DIR *d = opendir(dir);
    if (d == NULL)
        return 0;

    size_t found = 0;
    struct dirent *entry;
    while (found < max && (entry = readdir(d)) != NULL) {
        /* +2 for the '/' and the terminating '\0' */
        size_t size = strlen(dir) + strlen(entry->d_name) + 2;
        char *path = malloc(size);
        if (path == NULL)
            break;
        snprintf(path, size, "%s/%s", dir, entry->d_name);

        /* looks_encrypted rejects symlinks and directories (incl. . and ..) */
        if (looks_encrypted(path, threshold) == 1)
            flagged[found++] = path;    /* caller frees it */
        else
            free(path);
    }

    closedir(d);
    return found;
}
