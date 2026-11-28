/* Minimal Windows program used as an end-to-end fixture: the GUI test analyses
 * its imports. Built with MinGW-w64 by CI; it is never run. */
#include <stdio.h>
#include <windows.h>

int main(void) {
    printf("hello from pedep fixture %lu\n", (unsigned long)GetCurrentProcessId());
    return 0;
}
