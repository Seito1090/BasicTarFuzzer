#include "utils.h"
#include "test_cases.h"
#include "fuzzer.h"

/**
 * This function runs the bugX program on the given archive
 * It is based on the helper function in the help.c file
 * It is supposed that we work only with "archive.tar" everytime and that the header is modified to fit the test case each run. 
 * BugX has to be given in the form "./bugX"
 * @return -1 if the executable cannot be launched,
 *          0 if it is launched but does not print "*** The program has crashed ***",
 *          1 if it is launched and prints "*** The program has crashed ***".
 */
int run(char *bugX){
    int rv = 0; // The return value

    // Build the command
    char cmd[128];
    snprintf(cmd, sizeof(cmd), "%s %s", bugX, "archive.tar");

    // Run the command
    char buf[33];
    FILE *fp;
    if ((fp = popen(cmd, "r")) == NULL) {
        printf("Error opening pipe!\n");
        return -1;
    }

    // Check the output
    if(fgets(buf, 33, fp) == NULL) {
        //printf("No output\n");
        goto finally;
    }
    if(strncmp(buf, "*** The program has crashed ***\n", 33)) {
        //printf("Not the crash message\n");
        goto finally;
    } else {
        printf("Crash message\n");
        rv = 1;
        goto finally;
    }
    finally:
    if(pclose(fp) == -1) {
        printf("Command not found\n");
        rv = -1;
    }
    return rv;
}

/**
 * This function runs a single try on bugX using an archive with header in there
 * @param header: the pointer to the header
 *        bugX: name of the executable
 * @return 1: success
 *         0: no success
 */
int single_try(struct tar_t *header, char *bugX){
    // Recompute the checksum 
    calculate_checksum(header);

    // Write the header
    FILE *archive = fopen("archive.tar", "wb");
    fwrite(header, sizeof(*header), 1, archive);
    fclose(archive);

    // Run and check the output 
    int result = run(bugX);

    // Cleanup
    (void) remove(header->name);

    // Check what happened, if we get a 1 : hooray 
    if (result == 1){
        // Save the archive and return
        save_archive("archive.tar", bugX+2);
        return 1;
    } 
    return 0; 
}

/**
 * Fuzzes the provided executable 
 * @param the path to the executable
 * @return -1 if no executable is given,
 *          0 if the executable didn't crash,
 *          1 if the execuatble crashed.
 */
int main(int argc, char* argv[]){
    if (argc < 2) return -1;

    // Different test cases
    if(test_end(argv[1])) return 1;
    if(test_null(argv[1])) return 1;
    if(test_empty(argv[1])) return 1;
    if(test_logical_flaws(argv[1])) return 1;
    if(test_multiple_files(argv[1])) return 1;
    //if(test_link(argv[1])) return 1;

    printf("No crash found\n");
    return 0;
}
