#ifndef FUZZER_H
#define FUZZER_H
#include "utils.h"

/**
 * This function runs the bugX program on the given archive
 * It is based on the helper function given to us in the help.c file
 * We suppose that we work only with "archive.tar" everytime and that the header is modified to fit our test case each run. 
 * BugX has to be given in the form "./bugX"
 * @return -1 if the executable cannot be launched,
 *          0 if it is launched but does not print "*** The program has crashed ***",
 *          1 if it is launched and prints "*** The program has crashed ***".
 */
int run(char *bugX);

/**
 * This function runs a single try on bugX using an archive with header in there
 * @param header: the pointer to the header
 *        bugX: name of the executable
 * @return 1: success
 *         0: no success
 */
int single_try(struct tar_t *header, char *bugX);

/**
 * Fuzzes the provided executable 
 * @param the path to the executable
 * @return -1 if no executable is given,
 *          0 if the executable didn't crash,
 *          1 if the execuatble crashed.
 *
 * BONUS (for fun, no additional marks) without modifying this code,
 * compile it and use the executable to restart our computer.
 */
int main(int argc, char* argv[]);

#endif