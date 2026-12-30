#ifndef UTILS_H
#define UTILS_H

#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <errno.h>
#include <unistd.h>
#include <time.h>

// String fields 
#define NAME     0
#define LINKNAME 1
#define MAGIC    2
#define UNAME    3 
#define GNAME    4 

// Numerical fields
#define MODE     5
#define UID      6
#define GID      7
#define SIZE     8
#define MTIME    9
#define TYPEFLAG 10
#define VERSION  11

// Standard tar header
struct tar_t
{                              /* byte offset */
    char name[100];               /*   0 */
    char mode[8];                 /* 100 */
    char uid[8];                  /* 108 */
    char gid[8];                  /* 116 */
    char size[12];                /* 124 */
    char mtime[12];               /* 136 */
    char chksum[8];               /* 148 */
    char typeflag;                /* 156 */
    char linkname[100];           /* 157 */
    char magic[6];                /* 257 */
    char version[2];              /* 263 */
    char uname[32];               /* 265 */
    char gname[32];               /* 297 */
    char devmajor[8];             /* 329 */
    char devminor[8];             /* 337 */
    char prefix[155];             /* 345 */
    char padding[12];             /* 500 */
};

// Functions for general tasks 

/**
 * This function is used to initialize a new header. 
 * It uses values that are supposed to create a valid archive with an empty file named "empty.txt" and size 0.
 * We can further tweak the header later but this provides a good starting point. 
 * @param struct tar_t *header : pointer to the header structure used
 * @return the void
 */
void init_header(struct tar_t *header);

/**
 * Computes the checksum for a tar header and encode it on the header
 * @param entry: The tar header
 * @return the value of the checksum
 */
unsigned int calculate_checksum(struct tar_t* entry);

/**
 * This function saves an archive using the following format : success_bugX_archive.tar
 * @param archive_name: the name of the archive
 *        program_used: the name of the program used
 * @return void: it simply saves the archive
 */
void save_archive(char *archive_name, char *program_used);

/**
 * Determines if a field is in valid octal form
 * @param 
 */
int is_valid_octal_field(const char *field, int size);

/**
 * Fuzzes the name of the file, it tries different combinations of ASCII values that are not / or : (which would end up creating errors we are not looking for)
 * @param struct tar_t *header : a pointer to the header we want to fuzz the name
 *        char *bugX : the name of the program used to check the output 
 * @return 1: successfuly crashed bugX with an archive  
 *         0: no luck
 */
int fuzz_name(struct tar_t *header, char *bugX);

/**
 * Same as above just with numbers
 */
int fuzz_name_num(struct tar_t *header, char *bugX);

/**
 * This function allows to more easily fuzz a desired field.
 * @param struct tar_t *header : a pointer to the header we want to fuzz
 *        char *bugX : name of the program used for checking the output
 *        int field; the field we want to fuzz (refer to the tar header, it's simply the order they appear in there, omitting the checksum and the last 4 fields)
 *        int size: size of the field we want to fuzz
 * @return 1: successfuly crashed bugX with an archive  
 *         0: no luck
 */
int fuzz_numbers(struct tar_t *header, char *bugX, int field, int size);

/**
 * This function fuzzes the version field
 * @param header: the header
 *        bugX: executable
 * @return 1: successfuly crashed bugX with an archive  
 *         0: no luck 
 */
int fuzz_version(struct tar_t *header, char *bugX);

/**
 * This function fuzzes the typeflag field
 * @param header: the header
 *        bugX: executable
 * @return 1: successfuly crashed bugX with an archive  
 *         0: no luck 
 */
int fuzz_typeflag(struct tar_t *header, char *bugX);

/**
 * This function fuzzes the data part that comes right after a header with size 0 saved
 * @param header: the header
 *        bugX: executable
 * @return 1: successfuly crashed bugX with an archive  
 *         0: no luck 
 */
int fuzz_outside(struct tar_t *header, char *bugX);

#endif