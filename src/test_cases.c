#include "utils.h"
#include "test_cases.h"


int test_empty(char *bugX){
    // We start by generating a correct header for this archive
    struct tar_t *our_header = (struct tar_t*) malloc(sizeof(struct tar_t));
    if (our_header == NULL) return 0;
    int ret = 0;

    // Fill the header with default values (in this case no further changes are needed)
    init_header(our_header); 
    
    // We can now start working on the bloody thing, aka we fuzzzzzz
    // Just make sure we actually do reset the header afterwards to avoid having early checks in the executable stopping the execution
    if(fuzz_version(our_header, bugX)){ ret = 1; goto fin; }
    init_header(our_header);
    
    if (fuzz_typeflag(our_header, bugX)){ ret = 1; goto fin; }
    init_header(our_header);
    
    if (fuzz_outside(our_header, bugX)){ ret = 1; goto fin; }
    init_header(our_header);
    
    if (fuzz_numbers(our_header, bugX, UID, 8)){ ret = 1; goto fin; }
    init_header(our_header);

    if (fuzz_numbers(our_header, bugX, GID, 8)){ ret = 1; goto fin; }
    init_header(our_header);

    if (fuzz_numbers(our_header, bugX, MODE, 8)){ ret = 1; goto fin; }
    init_header(our_header);

    if (fuzz_numbers(our_header, bugX, SIZE, 12)){ ret = 1; goto fin; }
    init_header(our_header);

    if (fuzz_numbers(our_header, bugX, MTIME, 12)){ ret = 1; goto fin; }
    init_header(our_header);

    if (fuzz_numbers(our_header, bugX, UNAME, 32)){ ret = 1; goto fin; }
    init_header(our_header);

    if (fuzz_numbers(our_header, bugX, GNAME, 32)){ ret = 1; goto fin; }
    init_header(our_header);

    if(fuzz_name_num(our_header, bugX)){ ret = 1; goto fin; }
    init_header(our_header);
    
    if(fuzz_name(our_header, bugX)){ ret = 1; goto fin; }

    fin:
    free(our_header);
    return ret; 
}

int test_null(char *bugX){
    if (bugX == NULL) return 0;

    struct tar_t *header = (struct tar_t*) malloc(sizeof(struct tar_t));
    if (header == NULL) return 0;

    int ret = 0;

    // name:
    init_header(header);
    memset(header->name, '1', 100); // name has a size of 100 bytes so we fill all of it
    if (single_try(header, bugX)){ ret = 1; goto finish; }
    
    // mode 
    init_header(header);
    memset(header->mode, '1', 8);
    if (single_try(header, bugX)) { ret = 1; goto finish; }
    
    // uid
    init_header(header);
    memset(header->uid, '1', 8);
    if (single_try(header, bugX)) { ret = 1; goto finish; }

    // gid
    init_header(header);
    memset(header->gid, '1', 8);
    if (single_try(header, bugX)) { ret = 1; goto finish; }

    // size
    init_header(header);
    memset(header->size, '1', 12);
    if (single_try(header, bugX)) { ret = 1; goto finish; }
    
    // mtime
    init_header(header);
    memset(header->mtime, '1', 12);
    if (single_try(header, bugX)) { ret = 1; goto finish; }
    
    // chcksum TODO : single try recompute la checksum !
    init_header(header);
    memset(header->chksum, '1', 8);
    if (single_try(header, bugX)) { ret = 1; goto finish; }

    // typeflag 
    init_header(header);
    header->typeflag = '1';
    if (single_try(header, bugX)) { ret = 1; goto finish; }
    
    // linkname 
    init_header(header);
    memset(header->linkname, '1', 100);
    if (single_try(header, bugX)) { ret = 1; goto finish; }

    // magic
    init_header(header);
    memset(header->magic, '1', 6);
    if (single_try(header, bugX)) { ret = 1; goto finish; }

    // version
    init_header(header);
    memset(header->version, '1', 1);
    if (single_try(header, bugX)) { ret = 1; goto finish; }

    // uname
    init_header(header);
    memset(header->uname, '1', 32);
    if (single_try(header, bugX)) { ret = 1; goto finish; }

    // gname
    init_header(header);
    memset(header->gname, '1', 32);
    if (single_try(header, bugX)) { ret = 1; goto finish; }

    // devmajor
    init_header(header);
    memset(header->devmajor, '1', 8);
    if (single_try(header, bugX)) { ret = 1; goto finish; }

    // devminor
    init_header(header);
    memset(header->devminor, '1', 8);
    if (single_try(header, bugX)) { ret = 1; goto finish; }

    // prefix
    init_header(header);
    memset(header->prefix, '1', 155);
    if (single_try(header, bugX)) { ret = 1; goto finish; }

    finish:
    if (ret) printf("Found a bug when when testing null values in the header on program %s\n", bugX);

    return ret; 
}

int test_logical_flaws(char *bugX) {
    if (bugX == NULL) return 0;

    // We start by generating a correct header for this archive
    struct tar_t *our_header = (struct tar_t*) malloc(sizeof(struct tar_t));
    if (our_header == NULL) return 0;
    int ret = 0;

    // Test 1 : Format string name
    init_header(our_header);
    strncpy(our_header->name, "%s%s%s%s%s%x%n%x", sizeof(our_header->name) - 1);
    if (single_try(our_header, bugX)) { ret = 1; goto test_cases_end; }

    // Test 2 : Format string linkname
    init_header(our_header);
    strncpy(our_header->linkname, "%s%s%s%s%s%x%n%x", sizeof(our_header->linkname) - 1);
    if (single_try(our_header, bugX)) { ret = 1; goto test_cases_end; }

    // Test 3 : Format string magic
    init_header(our_header);
    strncpy(our_header->magic, "%s%n", sizeof(our_header->magic) - 1);
    if (single_try(our_header, bugX)) { ret = 1; goto test_cases_end; }

    // Test 4 : Format string uname
    init_header(our_header);
    strncpy(our_header->uname, "%s%s%s%s%s%x%n%x", sizeof(our_header->uname) - 1);
    if (single_try(our_header, bugX)) { ret = 1; goto test_cases_end; }

    // Test 5 : Format string gname
    init_header(our_header);
    strncpy(our_header->gname, "%s%s%s%s%s%x%n%x", sizeof(our_header->gname) - 1);
    if (single_try(our_header, bugX)) { ret = 1; goto test_cases_end; }

    // Test 6 : Huge valid octal size
    init_header(our_header);
    memcpy(our_header->size, "77777777777", 11); // max valid octal in 11 digits
    if (single_try(our_header, bugX)) { ret = 1; goto test_cases_end; }

    // Test 7 : Invalid octal size
    init_header(our_header);
    memcpy(our_header->size, "99999999999", 11);
    if (single_try(our_header, bugX)) { ret = 1; goto test_cases_end; }

    // Test 8 : Negative size
    init_header(our_header);
    memcpy(our_header->size, "-1234567899", 11);
    if (single_try(our_header, bugX)) { ret = 1; goto test_cases_end; }

    // Test 9 : Empty magic (all zeros)
    init_header(our_header);
    memset(our_header->magic, 0, sizeof(our_header->magic));
    if (single_try(our_header, bugX)) { ret = 1; goto test_cases_end; }

    // Test 10 : Broken symlink, size != 0 with a symlink flag
    // normal symlink : typeflag='2' (source wikipedia bc this documentation is not clear at all), must have size=0 and linkname pointing to target
    init_header(our_header);
    our_header->typeflag = '2';
    strncpy(our_header->linkname, "some_target.txt", sizeof(our_header->linkname) - 1);
    memcpy(our_header->size, "00000000777", 11);
    if (single_try(our_header, bugX)) { ret = 1; goto test_cases_end; }

    // Test 11 : Broken symlink, size=0, non-empty linkname, no actual data block after
    // bad path test
    init_header(our_header);
    our_header->typeflag = '2';
    strncpy(our_header->linkname, "../../../../etc/passwd", sizeof(our_header->linkname) - 1); 
    memcpy(our_header->size, "00000000000", 11);
    if (single_try(our_header, bugX)) { ret = 1; goto test_cases_end; }

    // Test 12 : Path traversal in name
    init_header(our_header);
    strncpy(our_header->name, "../../../../../../../../../tmp/test.txt", sizeof(our_header->name) - 1);
    if (single_try(our_header, bugX)) { ret = 1; goto test_cases_end; }

    // Test 13 : Absolute path in name 
    init_header(our_header);
    strncpy(our_header->name, "/home/test.txt", sizeof(our_header->name) - 1);
    if (single_try(our_header, bugX)) {ret = 1; goto test_cases_end; }

    
    test_cases_end:
    free(our_header);
    return ret;
}

int test_multiple_files(char *bugX) {
    if (bugX == NULL) return 0;

    struct tar_t *header_a = (struct tar_t*) malloc(sizeof(struct tar_t));
    struct tar_t *header_b = (struct tar_t*) malloc(sizeof(struct tar_t));
    if (header_a == NULL || header_b == NULL) {
        free(header_a);
        free(header_b);
        return 0;
    }


    FILE *archive;

    
    // ================= Test 1 =================
    // 1 valid header + its data block + a broken second header
    // The parser must correctly skip the data block of the first entry (Wikipedia : The file data is written unaltered except that its length is rounded up to a multiple of 512 bytes.)
    // then read a corrupted second header
    

    init_header(header_a);
    strncpy(header_a->name, "file1.txt", sizeof(header_a->name) - 1);
    memcpy(header_a->size, "00000000001", 11); // 1 byte of data -> 1 full 512-byte data block
    calculate_checksum(header_a);

    init_header(header_b);
    memset(header_b, 0xFF, sizeof(*header_b)); // fully broken second header
    calculate_checksum(header_b);

    archive = fopen("archive.tar", "wb");
    if (archive == NULL) { free(header_a); free(header_b); return 0; }
    fwrite(header_a, sizeof(*header_a), 1, archive); // write first header
    char data_block[512] = {0};
    data_block[0] = 'A'; // put actual data in case
    fwrite(data_block, sizeof(data_block), 1, archive); // write file content of file1.txt
    fwrite(header_b, sizeof(*header_b), 1, archive);    // write broken second header
    fclose(archive);

    if (run(bugX) == 1) {
        save_archive("archive.tar", bugX + 2);
        printf("Found a bug with valid+datablock+broken header on program %s\n", bugX);
        free(header_a); free(header_b);
        return 1;
    }


    // ================= Test 2 ================= 
    // 2 headers in a row, expected size but no data block in between
    // file1.txt + non-zero size but no data block follows (+no end-of-archive entries ?)
    

    init_header(header_a);
    strncpy(header_a->name, "file1.txt", sizeof(header_a->name) - 1);
    memcpy(header_a->size, "00000000001", 11); // just needs to have less than 512
    calculate_checksum(header_a);

    init_header(header_b); // default size of 0
    strncpy(header_b->name, "file2.txt", sizeof(header_b->name) - 1);
    calculate_checksum(header_b);

    archive = fopen("archive.tar", "wb");
    if (archive == NULL) { free(header_a); free(header_b); return 0; }
    fwrite(header_a, sizeof(*header_a), 1, archive); 
    fwrite(header_b, sizeof(*header_b), 1, archive);
    fclose(archive);

    if (run(bugX) == 1) {
        save_archive("archive.tar", bugX + 2);
        printf("Found a bug with 2 headers in a row on program %s\n", bugX);
        free(header_a); free(header_b);
        return 1;
    }


    // ================= Test 3 ================= 
    // Valid header + valid data block + end-of-archive entry (two 512-byte zero blocks)
    // then another hidden header after the EOA
    

    init_header(header_a);
    strncpy(header_a->name, "file1.txt", sizeof(header_a->name) - 1);
    memcpy(header_a->size, "00000000001", 11);
    calculate_checksum(header_a);

    init_header(header_b);
    strncpy(header_b->name, "hidden.txt", sizeof(header_b->name) - 1);
    calculate_checksum(header_b);

    archive = fopen("archive.tar", "wb");
    if (archive == NULL) { free(header_a); free(header_b); return 0; }

    // Write header 1
    fwrite(header_a, sizeof(*header_a), 1, archive);

    // Write file content
    memset(data_block, 0, sizeof(data_block));
    data_block[0] = 'A';
    fwrite(data_block, sizeof(data_block), 1, archive);

    // Write the two EOA entries (reuse of the data_block var)
    memset(data_block, 0, sizeof(data_block));
    fwrite(data_block, sizeof(data_block), 1, archive);
    fwrite(data_block, sizeof(data_block), 1, archive);

    // Write header 2
    fwrite(header_b, sizeof(*header_b), 1, archive);
    fclose(archive);

    if (run(bugX) == 1) {
        save_archive("archive.tar", bugX + 2);
        printf("Found a bug with header after EOA on program %s\n", bugX);
        free(header_a); free(header_b);
        return 1;
    }


    // ================= Test 4 =================
    // Two valid headers but with the same name, size = 0 (so two identicall headers here)
    

    init_header(header_a);
    strncpy(header_a->name, "file1.txt", sizeof(header_a->name) - 1);
    calculate_checksum(header_a);

    init_header(header_b); 
    strncpy(header_b->name, "file1.txt", sizeof(header_b->name) - 1);
    calculate_checksum(header_b);

    archive = fopen("archive.tar", "wb");
    
    // Write header 1
    fwrite(header_a, sizeof(*header_a), 1, archive); 
    // Write header 2
    fwrite(header_b, sizeof(*header_b), 1, archive);    
    fclose(archive);

    if (run(bugX) == 1) {
        save_archive("archive.tar", bugX + 2);
        printf("Found a bug with 2 identical header in a row on program %s\n", bugX);
        free(header_a); free(header_b);
        return 1;
    }

    free(header_a);
    free(header_b);

    return 0;
}

int test_end(char *bugX){
    if (bugX == NULL)return 0;

    struct tar_t *header = (struct tar_t*) malloc(sizeof(struct tar_t));
    if (header == NULL) return 0;

    char end_buffer[515];

    // Compute the checksum 
    calculate_checksum(header);

    // Write the header and buffer
    FILE *archive = fopen("archive.tar", "wb");
    if (archive == NULL) return 0;
    fwrite(header, sizeof(*header), 1, archive);
    fseek(archive, 500, SEEK_SET);
    fwrite(end_buffer, sizeof(*end_buffer), 1, archive);
    fclose(archive);

    // Run and check the output 
    int result = run(bugX);

    // Check what happened, if we get a 1 : hooray 
    if (result == 1){
        // Save the archive
        save_archive("archive.tar", bugX+2);
        printf("Found a bug when fuzzing outside the header on program %s\n", bugX);
        return 1;
    } 

    char end_buffer0[315];

    archive = fopen("archive.tar", "wb");
    if (archive == NULL) return 0;
    fseek(archive, 500, SEEK_SET);
    fwrite(end_buffer0, sizeof(*end_buffer0), 1, archive);
    fclose(archive);

    // Run and check the output 
    result = run(bugX);

    // Check what happened, if we get a 1 : hooray 
    if (result == 1){
        // Save the archive
        save_archive("archive.tar", bugX+2);
        printf("Found a bug when fuzzing outside the header on program %s\n", bugX);
        return 1;
    } 

    return 0;
}

int test_folders(char *bugX) {

    if (bugX == NULL) return 0;

    struct tar_t header_folder;
    struct tar_t header_file;

    FILE *archive;

    // Test 1 : Correct folder header alone
    init_header(&header_folder);
    strncpy(header_folder.name, "folder/", sizeof(header_folder.name) - 1);
    memcpy(header_folder.size, "00000000000", 11);
    memcpy(header_folder.mode, "0000775", 7); 
    header_folder.typeflag = '5';
    calculate_checksum(&header_folder);

    // Write the folder header
    archive = fopen("archive.tar", "wb");
    fwrite(&header_folder, sizeof(header_folder), 1, archive);
    fclose(archive);

    if (run(bugX) == 1) {
        save_archive("archive.tar", bugX + 2);
        printf("Found a bug with in folders test on program %s\n", bugX);
        return 1;
    }
/*
    // Test 2 : Correct file header alone -> prevent the program from stopping
    init_header(&header_file);
    strncpy(header_file.name, "missing_dir/file.txt", sizeof(header_file.name) - 1);
    memcpy(header_file.size, "00000000001", 11);
    calculate_checksum(&header_file);

    archive = fopen("archive.tar", "wb");
    fwrite(&header_file, sizeof(header_file), 1, archive);
    fclose(archive);

    if (run(bugX) == 1) {
        save_archive("archive.tar", bugX + 2);
        printf("Found a bug with in folders test on program %s\n", bugX);
        return 1;
    }
*/
    // Test 3 : Folder header with size > 0

    init_header(&header_folder);
    strncpy(header_folder.name, "folder/", sizeof(header_folder.name) - 1);
    memcpy(header_folder.size, "00000000001", 11);
    memcpy(header_folder.mode, "0000775", 7); 
    header_folder.typeflag = '5';
    calculate_checksum(&header_folder);

    archive = fopen("archive.tar", "wb");
    fwrite(&header_folder, sizeof(header_folder), 1, archive);
    

    init_header(&header_file);
    strncpy(header_file.name, "missing_dir/file.txt", sizeof(header_file.name) - 1);
    memcpy(header_file.size, "00000000001", 11);
    calculate_checksum(&header_file);

    fwrite(&header_file, sizeof(header_file), 1, archive);
    
    fclose(archive);

    if (run(bugX) == 1) {
        save_archive("archive.tar", bugX + 2);
        printf("Found a bug with in folders test on program %s\n", bugX);
        return 1;
    }


    // Test 4 : Folder header but typeflag is 0 (file) instead of 5
    init_header(&header_folder);
    strncpy(header_folder.name, "folder/", sizeof(header_folder.name) - 1);
    memcpy(header_folder.size, "00000000000", 11);
    memcpy(header_folder.mode, "0000775", 7);
    header_folder.typeflag = '0';
    calculate_checksum(&header_folder);

    archive = fopen("archive.tar", "wb");
    fwrite(&header_folder, sizeof(header_folder), 1, archive);
    fclose(archive);

    if (run(bugX) == 1) {
        save_archive("archive.tar", bugX + 2);
        printf("Found a bug with in folders test on program %s\n", bugX);
        return 1;
    }

    // Test 5 : Folder header but name lacks trailing '/'
    init_header(&header_folder);
    strncpy(header_folder.name, "folder", sizeof(header_folder.name) - 1);
    memcpy(header_folder.size, "00000000000", 11);
    memcpy(header_folder.mode, "0000775", 7);
    header_folder.typeflag = '5';
    calculate_checksum(&header_folder);

    archive = fopen("archive.tar", "wb");
    fwrite(&header_folder, sizeof(header_folder), 1, archive);
    fclose(archive);

    if (run(bugX) == 1) {
        save_archive("archive.tar", bugX + 2);
        printf("Found a bug with in folders test on program %s\n", bugX);
        return 1;
    }

    // Test 6 : Folder header with mode (000)

    init_header(&header_folder);
    strncpy(header_folder.name, "folder", sizeof(header_folder.name) - 1);
    memcpy(header_folder.size, "00000000000", 11);
    memcpy(header_folder.mode, "0000000", 7);
    header_folder.typeflag = '5';
    calculate_checksum(&header_folder);

    archive = fopen("archive.tar", "wb");
    fwrite(&header_folder, sizeof(header_folder), 1, archive);
    fclose(archive);

    if (run(bugX) == 1) {
        save_archive("archive.tar", bugX + 2);
        printf("Found a bug with in folders test on program %s\n", bugX);
        return 1;
    }

    // Test 7 : File header but name doesn't contains the parent folder name
    init_header(&header_folder);
    strncpy(header_folder.name, "folder_a/", sizeof(header_folder.name) - 1);
    memcpy(header_folder.size, "00000000000", 11);
    memcpy(header_folder.mode, "0000775", 7);
    header_folder.typeflag = '5';
    calculate_checksum(&header_folder);

    init_header(&header_file);
    strncpy(header_file.name, "folder_b/file.txt", sizeof(header_file.name) - 1); // different parent
    memcpy(header_file.size, "00000000000", 11);
    calculate_checksum(&header_file);

    archive = fopen("archive.tar", "wb");
    fwrite(&header_folder, sizeof(header_folder), 1, archive);
    fwrite(&header_file,   sizeof(header_file),   1, archive);
    fclose(archive);

    if (run(bugX) == 1) {
        save_archive("archive.tar", bugX + 2);
        printf("Found a bug with in folders test on program %s\n", bugX);
        return 1;
    }


    // Test 8 : File header but typeflag is 5
    init_header(&header_file);
    strncpy(header_file.name, "file.txt", sizeof(header_file.name) - 1);
    memcpy(header_file.size, "00000000001", 11);
    header_file.typeflag = '5'; 
    calculate_checksum(&header_file);

    archive = fopen("archive.tar", "wb");
    fwrite(&header_file, sizeof(header_file), 1, archive);
    fclose(archive);

    if (run(bugX) == 1) {
        save_archive("archive.tar", bugX + 2);
        printf("Found a bug with in folders test on program %s\n", bugX);
        return 1;
    }

    // Test 9 : File header name ends with '/'
    init_header(&header_file);
    strncpy(header_file.name, "file.txt/", sizeof(header_file.name) - 1);
    memcpy(header_file.size, "00000000001", 11);
    header_file.typeflag = '0';
    calculate_checksum(&header_file);

    archive = fopen("archive.tar", "wb");
    fwrite(&header_file, sizeof(header_file), 1, archive);
    fclose(archive);

    if (run(bugX) == 1) {
        save_archive("archive.tar", bugX + 2);
        printf("Found a bug with in folders test on program %s\n", bugX);
        return 1;
    }

    // Test 10 : root folder
    init_header(&header_folder);
    strncpy(header_folder.name, "/", sizeof(header_folder.name) - 1);
    memcpy(header_folder.size, "00000000000", 11);
    memcpy(header_folder.mode, "0000775", 7); 
    header_folder.typeflag = '5';
    calculate_checksum(&header_folder);

    // Write the folder header
    archive = fopen("archive.tar", "wb");
    fwrite(&header_folder, sizeof(header_folder), 1, archive);
    fclose(archive);

    if (run(bugX) == 1) {
        save_archive("archive.tar", bugX + 2);
        printf("Found a bug with in folders test on program %s\n", bugX);
        return 1;
    }


    return 0;
}

/*int test_link(char *bugX){
    struct tar_t* header = (struct tar_t*) malloc(sizeof(struct tar_t));

    init_header(header);

    memcpy(header->linkname, header->name, sizeof(header->name));

    int run = single_try(header, bugX);

    if (run(bugX) == 1) {
        save_archive("archive.tar", bugX + 2);
        printf("Found a bug with in linkname test on program %s\n", bugX);
        return 1;
    }

    return 0;
}*/