/* prefer.c - librnp harness for the PQ-preference API, which rnp's CLI does not expose.
 * usage: prefer <0|1> <out.pgp> <cert1> <fpr1> [<cert2> <fpr2> ...]
 *   1 => rnp_op_encrypt_prefer_pqc_enc_subkey() is called before the recipients are added.
 * Prints, per recipient, the subkey that rnp_key_get_default_key(..,"encrypt",flags) selects. */
#include <rnp/rnp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define CK(x) do { rnp_result_t r_ = (x); if (r_) { printf("   [prefer] %s failed: 0x%x\n", #x, (unsigned) r_); return 1; } } while (0)
int main(int argc, char **argv) {
    if (argc < 5 || (argc - 3) % 2) { fprintf(stderr, "usage\n"); return 2; }
    int pref = atoi(argv[1]);
    rnp_ffi_t ffi; CK(rnp_ffi_create(&ffi, "GPG", "GPG"));
    rnp_input_t msg; rnp_output_t out;
    CK(rnp_input_from_memory(&msg, (const uint8_t *) "hello\n", 6, false));
    CK(rnp_output_to_path(&out, argv[2]));
    rnp_op_encrypt_t op; CK(rnp_op_encrypt_create(&op, ffi, msg, out));
    if (pref) CK(rnp_op_encrypt_prefer_pqc_enc_subkey(op));
    for (int i = 3; i < argc; i += 2) {
        rnp_input_t in; CK(rnp_input_from_path(&in, argv[i]));
        CK(rnp_import_keys(ffi, in, RNP_LOAD_SAVE_PUBLIC_KEYS | RNP_LOAD_SAVE_PERMISSIVE, NULL));
        rnp_input_destroy(in);
        rnp_key_handle_t k = NULL; CK(rnp_locate_key(ffi, "fingerprint", argv[i + 1], &k));
        if (!k) { printf("   [prefer] key %s not found\n", argv[i + 1]); return 1; }
        rnp_key_handle_t d = NULL; char *alg = NULL, *kid = NULL;
        rnp_result_t r = rnp_key_get_default_key(k, "encrypt", pref ? RNP_KEY_PREFER_PQC_ENC_SUBKEY : 0, &d);
        if (!r && d) { rnp_key_get_alg(d, &alg); rnp_key_get_keyid(d, &kid);
            printf("   [prefer=%d] default encryption subkey of %.16s...: %s keyid=%s\n", pref, argv[i + 1], alg, kid); }
        rnp_result_t ra = rnp_op_encrypt_add_recipient(op, k);
        printf("   [prefer=%d] add_recipient -> 0x%x\n", pref, (unsigned) ra);
    }
    CK(rnp_op_encrypt_set_cipher(op, "AES256"));
    rnp_result_t re = rnp_op_encrypt_execute(op);
    printf("   [prefer=%d] encrypt execute -> 0x%x\n", pref, (unsigned) re);
    rnp_op_encrypt_destroy(op); rnp_output_destroy(out); rnp_input_destroy(msg); rnp_ffi_destroy(ffi);
    return re ? 1 : 0;
}
