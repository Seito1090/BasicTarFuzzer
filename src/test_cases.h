#ifndef TEST_CASES_H
#define TEST_CASES_H

#include "utils.h"
#include "fuzzer.h"

/**
 * This is the first case our fuzzer takes into account, an archive with a single header representing an empty text file
 * @param bugX: executable
 * @return 1: successfuly crashed bugX with an archive  
 *         0: no luck 
 */
int test_empty(char *bugX);

/**
 * This function tests the omition of the null value, everywhere
 * @param header: the header
 *        bugX: executable
 * @return 1: successfuly crashed bugX with an archive  
 *         0: no luck
 */
int test_null(char *bugX);

/**
 * This function tests logical flaws in the header
 * It tests format strings, invalid sizes, broken symlinks, and empty magic
 * @param bugX: executable
 * @return 1: successfully crashed bugX with an archive
 *         0: no luck
 */
int test_logical_flaws(char *bugX);

/**
 * This function tests archives with multiple headers.
 * @param bugX: executable
 * @return 1: successfully crashed bugX with an archive
 *         0: no luck
 */
int test_multiple_files(char *bugX);

/**
 * This function checks if no issues are present if the null values at the end exceed 512 bytes
 */
int test_end(char *bugX);

/**
 * This function tests archives containing folders with broken headers.
 * @param bugX: executable
 * @return 1: successfully crashed bugX with an archive
 *         0: no luck
 */
int test_folders(char *bugX);

#endif