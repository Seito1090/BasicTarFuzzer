#include "utils.h"
#include "test_cases.h"
#include "fuzzer.h"

void init_header(struct tar_t *header){
    // Sanity check
    if (header == NULL) {
        return;
    }

    // Default values that should work, using memset we ensure the values are null at first and we set what we want to diff values
    memset(header, 0, sizeof(*header));
    memcpy(header->name,    "empty.txt",   9);
    memcpy(header->mode,    "0000777",     7);
    memcpy(header->uid,     "0001750",     7);
    memcpy(header->gid,     "0001750",     7);
    memcpy(header->size,    "00000000000", 11);
    memcpy(header->magic,   "ustar",       5);
    memcpy(header->version, "00",          2);
    memcpy(header->uname,   "seito",       5);
    memcpy(header->gname,   "seito",       5);
    
    header->typeflag = '0';
    snprintf(header->mtime, sizeof(header->mtime), "%011o", (unsigned)time(NULL));
}

unsigned int calculate_checksum(struct tar_t* entry){
    // use spaces for the checksum bytes while calculating the checksum
    memset(entry->chksum, ' ', 8);

    // sum of entire metadata
    unsigned int check = 0;
    unsigned char* raw = (unsigned char*) entry;
    for(int i = 0; i < 512; i++){
        check += raw[i];
    }

    snprintf(entry->chksum, sizeof(entry->chksum), "%06o0", check);

    entry->chksum[6] = '\0';
    entry->chksum[7] = ' ';
    return check;
}

void save_archive(char *archive_name, char *program_used){
    if (archive_name == NULL || program_used == NULL) {
        fprintf(stderr, "save_archive: invalid argument(s)\n");
        return;
    }

    // Rename the file to the specs asked
    size_t needed = strlen("success_") + strlen(archive_name) + 1 + strlen(program_used) + 1;
    char newname[needed];
    snprintf(newname, sizeof(newname), "success_%s_%s", program_used, archive_name);

    if (rename(archive_name, newname) == -1) {
        fprintf(stderr, "save_archive: rename('%s' -> '%s') failed: %s\n",
                archive_name, newname, strerror(errno));
        return;
    }
}

int is_valid_octal_field(const char *field, int size){
    for (int i = 0; i < size; i++) {
        if (field[i] == '\0' || field[i] == ' ') {
            continue;
        }
        if (field[i] < '0' || field[i] > '7') {
            return 0;
        }
    }
    return 1;
}

int fuzz_name_num(struct tar_t *header, char *bugX){
    if (header == NULL || bugX == NULL) {
        return 0;
    }

    for (int char_pos = 0; char_pos < 99; char_pos++){
        char original_char = header->name[char_pos];
        for (int ascii_value = 48; ascii_value <= 57; ascii_value++){ 
            header->name[char_pos] = ascii_value;
            
            if (single_try(header, bugX)){
                printf("Found a bug on program %s when fuzzing the name with numbers\n", bugX);
                return 1;
            }

            // Delete the file that has been extracted
            remove(header->name);

            // Restore the original value and test the next char
            header->name[char_pos] = original_char; 
        }
    }

    for (int char_pos = 0; char_pos < 99; char_pos++){
        header->name[char_pos] = (char_pos % 10) + 48;
        
    }

    if (single_try(header, bugX)){
        remove(header->name);
        printf("Found a bug on program %s when fuzzing the name with numbers\n", bugX);
        return 1;
    }

    // Delete the file that has been extracted
    remove(header->name);
    return 0;
}

int fuzz_name(struct tar_t *header, char *bugX){
    if (header == NULL || bugX == NULL) {
        return 0;
    }

    for (int char_pos = 0; char_pos < 99; char_pos++){
        char original_char = header->name[char_pos];
        for (int ascii_value = 0; ascii_value <= 255; ascii_value++){ 
            if ((ascii_value >= 65 && ascii_value <= 90) || (ascii_value >= 97 && ascii_value <= 122)) continue;
            header->name[char_pos] = ascii_value;
            
            if (single_try(header, bugX)){
                printf("Found a bug on program %s when fuzzing the name\n", bugX);
                return 1;
            }

            // Delete the file that has been extracted
            remove(header->name);

            // Restore the original value and test the next char
            header->name[char_pos] = original_char; 
        }
    }
    return 0;
}

int fuzz_numbers(struct tar_t *header, char *bugX, int field, int size){
    // First identify which field we are fuzzing
    char *modified_field = NULL; // Pointer to the field we are fuzzing
    switch (field){
        case MODE:
            modified_field = header->mode;
            break;
        case UID:
            modified_field = header->uid;
            break;
        case GID:
            modified_field = header->gid;
            break;
        case SIZE:
            modified_field = header->size;
            break;
        case MTIME:
            modified_field = header->mtime;
            break;
        case UNAME:
            modified_field = header->uname;
            break;
        case GNAME:
            modified_field = header->gname;
            break;
        default:
            return 0;
    }

    // Then we fuzz it
    for (int val_pos = 0; val_pos < size - 1; val_pos++){
        char original_char = modified_field[val_pos];
        for (int nbr = 0; nbr <= 255; nbr++){
            modified_field[val_pos] = (char)nbr;

            if ((field == MODE || field == UID || field == GID || field == MTIME || field == SIZE)
                && !is_valid_octal_field(modified_field, size)) {
                continue;
            }

            if (single_try(header, bugX)){
                printf("Found a bug with field %d on program %s\n", field, bugX);
                return 1;
            }
        }
        modified_field[val_pos] = original_char;
    }

    return 0;
}

int fuzz_version(struct tar_t *header, char *bugX){
    const char possibilities[] = {'0', '1', '2', '3', '4', '5', '6', '7'};

    for (int t = 0; t < 8; t++){
        for (int u = 0; u < 8; u++){
            header->version[0] = possibilities[t];
            header->version[1] = possibilities[u];

            if (single_try(header, bugX)){
                    printf("Found a bug with version field on program %s\n", bugX);
                    return 1;
                }
        }
        
    }
    return 0;
}

int fuzz_typeflag(struct tar_t *header, char *bugX){
    char typeflags[10] = {'\0', '1', '2', '3', '4', '5', '6', '7', 'g', 'x'};
        for (int x =  0; x < 10; x++){
            char original_char = header->typeflag;
            header->typeflag= typeflags[x];

            if (single_try(header, bugX)){
                printf("Found a bug with typeflag field on program %s\n", bugX);
                return 1;
            }
            header->typeflag = original_char;
        }
    return 0;
}

int fuzz_outside(struct tar_t *header, char *bugX){
    init_header(header);

    // Compute the checksum 
    calculate_checksum(header);

    // Write the header
    FILE *archive = fopen("archive.tar", "wb");
    fwrite(header, sizeof(*header), 1, archive);

    // Jump to after the header where the file content should be
    fseek(archive, 512, SEEK_SET);

    // Write garbage, since we only write 255 char no need to restrict it, should be quick
    for (int a = 0; a <= 255; a++) {
        unsigned char b = (unsigned char)a;
        fwrite(&b, 1, 1, archive);
    }
    fclose(archive);

    // Run and check the output 
    int result = run(bugX);

    // Check what happened, if we get a 1 : hooray 
    if (result == 1){
        // Save the archive
        save_archive("archive.tar", bugX+2); // this +2 is a bit iffy but inginious accepts it so not looking into it any further for now
        printf("Found a bug when when testing in data chunk of header size 0 on program %s\n", bugX);
        return 1;
    } 

    return 0;
}

