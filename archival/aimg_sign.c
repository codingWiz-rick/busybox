/* vi: set sw=4 ts=4: */
/*
 * aimg_sign.c — Android BootSignature v1 (DER/RSA/ECDSA) & ChromeOS futility Signer
 *
 * Included directly by archival/aimg.c.
 * Uses OpenSSL libcrypto (already linked into BusyBox) for X.509, PKCS#8,
 * ASN.1 DER serialization, SHA-256/384/512, RSA, and ECDSA operations.
 */

#include <openssl/asn1.h>
#include <openssl/asn1t.h>
#include <openssl/bio.h>
#include <openssl/bn.h>
#include <openssl/evp.h>
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
# include <openssl/core_names.h>
# include <openssl/param_build.h>
#endif
#include <openssl/pem.h>
#include <openssl/rsa.h>
#include <openssl/sha.h>
#include <openssl/x509.h>

static int aimg_avb2_verify_buf(const uint8_t *vb, size_t vb_sz,
				const uint8_t *img_buf, size_t img_orig_sz);

/*
 * BootSignature ::= SEQUENCE {
 *     formatVersion INTEGER,
 *     certificate Certificate,
 *     algorithmIdentifier AlgorithmIdentifier,
 *     authenticatedAttributes SEQUENCE {
 *         target PrintableString,
 *         length INTEGER
 *     },
 *     signature OCTET STRING
 * }
 */
typedef struct {
	ASN1_PRINTABLESTRING *target;
	ASN1_INTEGER *length;
} AIMG_AUTH_ATTRS;

DECLARE_ASN1_FUNCTIONS(AIMG_AUTH_ATTRS)
ASN1_SEQUENCE(AIMG_AUTH_ATTRS) = {
	ASN1_SIMPLE(AIMG_AUTH_ATTRS, target, ASN1_PRINTABLESTRING),
	ASN1_SIMPLE(AIMG_AUTH_ATTRS, length, ASN1_INTEGER)
} ASN1_SEQUENCE_END(AIMG_AUTH_ATTRS)
IMPLEMENT_ASN1_FUNCTIONS(AIMG_AUTH_ATTRS)

typedef struct {
	ASN1_INTEGER *formatVersion;
	X509 *certificate;
	X509_ALGOR *algorithmIdentifier;
	AIMG_AUTH_ATTRS *authenticatedAttributes;
	ASN1_OCTET_STRING *signature;
} AIMG_BOOT_SIG;

DECLARE_ASN1_FUNCTIONS(AIMG_BOOT_SIG)
ASN1_SEQUENCE(AIMG_BOOT_SIG) = {
	ASN1_SIMPLE(AIMG_BOOT_SIG, formatVersion, ASN1_INTEGER),
	ASN1_SIMPLE(AIMG_BOOT_SIG, certificate, X509),
	ASN1_SIMPLE(AIMG_BOOT_SIG, algorithmIdentifier, X509_ALGOR),
	ASN1_SIMPLE(AIMG_BOOT_SIG, authenticatedAttributes, AIMG_AUTH_ATTRS),
	ASN1_SIMPLE(AIMG_BOOT_SIG, signature, ASN1_OCTET_STRING)
} ASN1_SEQUENCE_END(AIMG_BOOT_SIG)
IMPLEMENT_ASN1_FUNCTIONS(AIMG_BOOT_SIG)

/* Compute exact AOSP v0..v4 payload size (excluding trailing signature/AVB footer) */
static size_t aimg_aosp_payload_size(const uint8_t *buf, size_t total_len)
{
	uint32_t kernel_sz, ramdisk_sz, second_sz, page_sz, hdr_ver;
	size_t off;

	if (total_len < 64 || memcmp(buf, BOOT_MAGIC, BOOT_MAGIC_SIZE) != 0)
		return total_len;

	kernel_sz  = SWAP_LE32(*(const uint32_t *)(buf + 8));
	ramdisk_sz = SWAP_LE32(*(const uint32_t *)(buf + 16));
	second_sz  = SWAP_LE32(*(const uint32_t *)(buf + 24));
	page_sz    = SWAP_LE32(*(const uint32_t *)(buf + 36));
	hdr_ver    = SWAP_LE32(*(const uint32_t *)(buf + 40));

	if (page_sz == 0 || (page_sz & (page_sz - 1)) != 0)
		return total_len;

	if (hdr_ver >= 3) {
		/* Header v3/v4: page size is fixed at 4096 */
		uint32_t v3_ksz = SWAP_LE32(*(const uint32_t *)(buf + 8));
		uint32_t v3_rsz = SWAP_LE32(*(const uint32_t *)(buf + 12));
		off = 4096U;
		off += ((size_t)v3_ksz + 4095U) & ~(size_t)4095U;
		off += ((size_t)v3_rsz + 4095U) & ~(size_t)4095U;
		if (hdr_ver >= 4 && total_len >= 1584) {
			uint32_t sig_sz = SWAP_LE32(*(const uint32_t *)(buf + 1580));
			off += ((size_t)sig_sz + 4095U) & ~(size_t)4095U;
		}
		return (off <= total_len) ? off : total_len;
	}

	/* Header v0/v1/v2 */
	off = page_sz;
	off += ((size_t)kernel_sz + page_sz - 1) & ~(size_t)(page_sz - 1);
	off += ((size_t)ramdisk_sz + page_sz - 1) & ~(size_t)(page_sz - 1);
	off += ((size_t)second_sz + page_sz - 1) & ~(size_t)(page_sz - 1);

	if (hdr_ver >= 1 && total_len >= 1636) {
		uint32_t dtbo_sz = SWAP_LE32(*(const uint32_t *)(buf + 1632));
		off += ((size_t)dtbo_sz + page_sz - 1) & ~(size_t)(page_sz - 1);
	}
	if (hdr_ver >= 2 && total_len >= 1652) {
		uint32_t dtb_sz = SWAP_LE32(*(const uint32_t *)(buf + 1648));
		off += ((size_t)dtb_sz + page_sz - 1) & ~(size_t)(page_sz - 1);
	}
	return (off <= total_len) ? off : total_len;
}

static const EVP_MD *aimg_md_for_pkey(EVP_PKEY *pkey)
{
	int id = EVP_PKEY_base_id(pkey);
	if (id == EVP_PKEY_EC) {
		int bits = EVP_PKEY_bits(pkey);
		if (bits > 384)
			return EVP_sha512();
		if (bits > 256)
			return EVP_sha384();
	}
	return EVP_sha256();
}

static X509 *aimg_load_x509(const char *path)
{
	size_t len = 0;
	uint8_t *buf = (uint8_t *)magiskboot_read_file(path, &len);
	BIO *bio;
	X509 *cert = NULL;

	if (!buf)
		bb_perror_msg_and_die("cannot open certificate %s", path);

	bio = BIO_new_mem_buf(buf, (int)len);
	if (bio) {
		cert = PEM_read_bio_X509(bio, NULL, NULL, NULL);
		if (!cert) {
			const unsigned char *p = buf;
			cert = d2i_X509(NULL, &p, (long)len);
		}
		BIO_free(bio);
	}
	free(buf);
	if (!cert)
		bb_error_msg_and_die("failed to parse X.509 certificate %s", path);
	return cert;
}

static EVP_PKEY *aimg_load_privkey(const char *path)
{
	size_t len = 0;
	uint8_t *buf = (uint8_t *)magiskboot_read_file(path, &len);
	BIO *bio;
	EVP_PKEY *pkey = NULL;

	if (!buf)
		bb_perror_msg_and_die("cannot open private key %s", path);

	bio = BIO_new_mem_buf(buf, (int)len);
	if (bio) {
		pkey = PEM_read_bio_PrivateKey(bio, NULL, NULL, NULL);
		if (!pkey) {
			const unsigned char *p = buf;
			PKCS8_PRIV_KEY_INFO *p8 = d2i_PKCS8_PRIV_KEY_INFO(NULL, &p, (long)len);
			if (p8) {
				pkey = EVP_PKCS82PKEY(p8);
				PKCS8_PRIV_KEY_INFO_free(p8);
			} else {
				p = buf;
				pkey = d2i_AutoPrivateKey(NULL, &p, (long)len);
			}
		}
		BIO_free(bio);
	}
	free(buf);
	if (!pkey)
		bb_error_msg_and_die("failed to parse private key %s", path);
	return pkey;
}

static int aimg_sign_cmd(int argc, char **argv)
{
	const char *in_path = NULL;
	const char *out_path = NULL;
	const char *cert_path = NULL;
	const char *key_path = NULL;
	const char *target_name = "/boot";
	int i, out_fd;
	uint8_t *buf = NULL;
	size_t total_sz = 0, payload_sz;
	X509 *cert;
	EVP_PKEY *pkey;
	AIMG_BOOT_SIG *bs;
	AIMG_AUTH_ATTRS *attrs;
	unsigned char *attr_der = NULL, *sig_der = NULL, *sig_bytes = NULL;
	int attr_len, sig_der_len;
	size_t sig_len = 0;
	EVP_MD_CTX *mctx;
	const X509_ALGOR *cert_alg;

	for (i = 2; i < argc; i++) {
		if (strcmp(argv[i], "--cert") == 0 && i + 1 < argc)
			cert_path = argv[++i];
		else if (strcmp(argv[i], "--key") == 0 && i + 1 < argc)
			key_path = argv[++i];
		else if (strcmp(argv[i], "--name") == 0 && i + 1 < argc)
			target_name = argv[++i];
		else if (!in_path)
			in_path = argv[i];
		else if (!out_path)
			out_path = argv[i];
		else
			bb_error_msg_and_die("unexpected argument: %s", argv[i]);
	}

	if (!in_path || !cert_path || !key_path)
		bb_error_msg_and_die("usage: aimg --sign <boot.img> --cert <x509.pem> --key <key.pk8> [--name /boot] [out.img]");

	if (!out_path)
		out_path = in_path;

	buf = (uint8_t *)magiskboot_read_file(in_path, &total_sz);
	if (!buf)
		bb_perror_msg_and_die("cannot open %s", in_path);

	payload_sz = aimg_aosp_payload_size(buf, total_sz);
	cert = aimg_load_x509(cert_path);
	pkey = aimg_load_privkey(key_path);

	attrs = AIMG_AUTH_ATTRS_new();
	ASN1_STRING_set(attrs->target, target_name, (int)strlen(target_name));
	ASN1_INTEGER_set_uint64(attrs->length, (uint64_t)payload_sz);
	attr_len = i2d_AIMG_AUTH_ATTRS(attrs, &attr_der);
	if (attr_len <= 0)
		bb_error_msg_and_die("failed to encode AuthenticatedAttributes");

	mctx = EVP_MD_CTX_new();
	if (!mctx || EVP_DigestSignInit(mctx, NULL, aimg_md_for_pkey(pkey), NULL, pkey) != 1
	 || EVP_DigestSignUpdate(mctx, buf, payload_sz) != 1
	 || EVP_DigestSignUpdate(mctx, attr_der, (size_t)attr_len) != 1
	 || EVP_DigestSignFinal(mctx, NULL, &sig_len) != 1) {
		bb_error_msg_and_die("BootSignature signing init/update failed");
	}
	sig_bytes = xmalloc(sig_len);
	if (EVP_DigestSignFinal(mctx, sig_bytes, &sig_len) != 1)
		bb_error_msg_and_die("BootSignature signing final failed");
	EVP_MD_CTX_free(mctx);

	bs = AIMG_BOOT_SIG_new();
	ASN1_INTEGER_set(bs->formatVersion, 1);
	X509_free(bs->certificate);
	bs->certificate = X509_dup(cert);
	cert_alg = X509_get0_tbs_sigalg(cert);
	X509_ALGOR_copy(bs->algorithmIdentifier, cert_alg);
	AIMG_AUTH_ATTRS_free(bs->authenticatedAttributes);
	bs->authenticatedAttributes = attrs;
	ASN1_OCTET_STRING_set(bs->signature, sig_bytes, (int)sig_len);

	sig_der_len = i2d_AIMG_BOOT_SIG(bs, &sig_der);
	if (sig_der_len <= 0)
		bb_error_msg_and_die("failed to encode BootSignature DER");

	out_fd = xopen3(out_path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
	xwrite(out_fd, buf, payload_sz);
	xwrite(out_fd, sig_der, (size_t)sig_der_len);
	xclose(out_fd);

	printf("Signed %s (%s, payload=%zu bytes, BootSignature=%d bytes) -> %s\n",
		in_path, target_name, payload_sz, sig_der_len, out_path);

	OPENSSL_free(sig_der);
	OPENSSL_free(attr_der);
	free(sig_bytes);
	AIMG_BOOT_SIG_free(bs);
	EVP_PKEY_free(pkey);
	X509_free(cert);
	free(buf);
	return 0;
}

static int aimg_verify_cmd(int argc, char **argv)
{
	const char *in_path = NULL;
	const char *cert_path = NULL;
	int i;
	uint8_t *buf = NULL;
	size_t total_sz = 0, payload_sz;
	const unsigned char *p;
	AIMG_BOOT_SIG *bs;
	X509 *cert;
	EVP_PKEY *pub;
	uint64_t attr_len_val = 0;
	unsigned char *attr_der = NULL;
	int attr_len;
	EVP_MD_CTX *mctx;
	int valid;

	for (i = 2; i < argc; i++) {
		if (strcmp(argv[i], "--cert") == 0 && i + 1 < argc)
			cert_path = argv[++i];
		else if (!in_path)
			in_path = argv[i];
		else
			bb_error_msg_and_die("unexpected argument: %s", argv[i]);
	}
	if (!in_path)
		bb_error_msg_and_die("usage: aimg --verify <boot.img> [--cert x509.pem]");

	buf = (uint8_t *)magiskboot_read_file(in_path, &total_sz);
	if (!buf)
		bb_perror_msg_and_die("cannot open %s", in_path);

	/* Auto-detect AVB 2.0 (AVB0 header or AVBf footer) before BootSignature v1 */
	if (total_sz >= sizeof(struct avb_vbmeta_image_header)
	 && memcmp(buf, AVB_MAGIC, AVB_MAGIC_LEN) == 0) {
		int rc = aimg_avb2_verify_buf(buf, total_sz, NULL, 0);
		free(buf);
		return rc;
	}
	if (total_sz >= sizeof(struct avb_footer)
	 && memcmp(buf + total_sz - sizeof(struct avb_footer), AVB_FOOTER_MAGIC, AVB_FOOTER_MAGIC_LEN) == 0) {
		const struct avb_footer *ft = (const struct avb_footer *)(buf + total_sz - sizeof(struct avb_footer));
		uint64_t vb_off = SWAP_BE64(ft->vbmeta_offset);
		uint64_t vb_sz = SWAP_BE64(ft->vbmeta_size);
		uint64_t orig_sz = SWAP_BE64(ft->original_image_size);
		if (vb_off + vb_sz <= total_sz && vb_sz >= sizeof(struct avb_vbmeta_image_header)
		 && orig_sz <= vb_off) {
			int rc = aimg_avb2_verify_buf(buf + vb_off, (size_t)vb_sz, buf, (size_t)orig_sz);
			free(buf);
			return rc;
		}
	}

	payload_sz = aimg_aosp_payload_size(buf, total_sz);
	if (payload_sz >= total_sz) {
		free(buf);
		bb_error_msg_and_die("%s: no BootSignature tail found", in_path);
	}

	p = buf + payload_sz;
	bs = d2i_AIMG_BOOT_SIG(NULL, &p, (long)(total_sz - payload_sz));
	if (!bs) {
		free(buf);
		bb_error_msg_and_die("%s: failed to decode BootSignature v1 DER", in_path);
	}

	ASN1_INTEGER_get_uint64(&attr_len_val, bs->authenticatedAttributes->length);
	if (attr_len_val != payload_sz) {
		AIMG_BOOT_SIG_free(bs);
		free(buf);
		bb_error_msg_and_die("BootSignature length mismatch (%llu != %zu)",
			(unsigned long long)attr_len_val, payload_sz);
	}

	cert = cert_path ? aimg_load_x509(cert_path) : bs->certificate;
	pub = X509_get_pubkey(cert);
	if (!pub)
		bb_error_msg_and_die("failed to extract public key from certificate");

	attr_len = i2d_AIMG_AUTH_ATTRS(bs->authenticatedAttributes, &attr_der);
	mctx = EVP_MD_CTX_new();
	valid = (mctx
	   && EVP_DigestVerifyInit(mctx, NULL, aimg_md_for_pkey(pub), NULL, pub) == 1
	   && EVP_DigestVerifyUpdate(mctx, buf, payload_sz) == 1
	   && EVP_DigestVerifyUpdate(mctx, attr_der, (size_t)attr_len) == 1
	   && EVP_DigestVerifyFinal(mctx,
			ASN1_STRING_get0_data(bs->signature),
			(size_t)ASN1_STRING_length(bs->signature)) == 1);

	printf("BootSignature v1 (%.*s, %zu bytes): %s\n",
		ASN1_STRING_length(bs->authenticatedAttributes->target),
		(const char *)ASN1_STRING_get0_data(bs->authenticatedAttributes->target),
		payload_sz, valid ? "VALID" : "INVALID");

	EVP_MD_CTX_free(mctx);
	OPENSSL_free(attr_der);
	EVP_PKEY_free(pub);
	if (cert_path)
		X509_free(cert);
	AIMG_BOOT_SIG_free(bs);
	free(buf);
	return valid ? 0 : 1;
}

/*
 * ChromeOS vbutil_kernel signing (port of Magisk futility.rs)
 */
#define CROS_ALIGN              4096U
#define CROS_VBLOCK_SIZE        65536U
#define CROS_CONFIG_SIZE        4096U
#define CROS_PARAMS_SIZE        4096U
#define CROS_BOOTLOADER_SIZE    4096U
#define CROS_TRAILER_SIZE       (CROS_CONFIG_SIZE + CROS_PARAMS_SIZE + CROS_BOOTLOADER_SIZE)
#define CROS_BODY_LOAD_ADDR     0x100000ULL
#define CROS_RSA2048_SIG_SIZE   256U
#define CROS_PRIVKEY_HDR_SIZE   8U

struct cros_vb_signature {
	uint32_t sig_offset;
	uint32_t reserved0;
	uint32_t sig_size;
	uint32_t reserved1;
	uint32_t data_size;
	uint32_t reserved2;
} __attribute__((packed));

struct cros_vb_kernel_preamble {
	uint32_t preamble_size;
	uint32_t reserved0;
	struct cros_vb_signature preamble_signature;
	uint32_t header_version_major;
	uint32_t header_version_minor;
	uint32_t kernel_version;
	uint32_t reserved1;
	uint64_t body_load_address;
	uint64_t bootloader_address;
	uint32_t bootloader_size;
	uint32_t reserved2;
	struct cros_vb_signature body_signature;
	uint64_t vmlinuz_header_address;
	uint32_t vmlinuz_header_size;
	uint32_t reserved3;
	uint32_t flags;
} __attribute__((packed));

static void cros_sign_sha256_evp(EVP_PKEY *pkey, const void *d1, size_t l1,
				 const void *d2, size_t l2,
				 const void *d3, size_t l3,
				 uint8_t out_sig[CROS_RSA2048_SIG_SIZE])
{
	EVP_MD_CTX *mctx = EVP_MD_CTX_new();
	size_t sig_len = CROS_RSA2048_SIG_SIZE;

	if (!mctx || EVP_DigestSignInit(mctx, NULL, EVP_sha256(), NULL, pkey) != 1
	 || (l1 > 0 && EVP_DigestSignUpdate(mctx, d1, l1) != 1)
	 || (l2 > 0 && EVP_DigestSignUpdate(mctx, d2, l2) != 1)
	 || (l3 > 0 && EVP_DigestSignUpdate(mctx, d3, l3) != 1)
	 || EVP_DigestSignFinal(mctx, out_sig, &sig_len) != 1
	 || sig_len != CROS_RSA2048_SIG_SIZE) {
		EVP_MD_CTX_free(mctx);
		bb_error_msg_and_die("ChromeOS RSA-2048 SHA256 signing failed");
	}
	EVP_MD_CTX_free(mctx);
}

static int aimg_sign_cros_cmd(int argc, char **argv)
{
	const char *in_path = NULL;
	const char *out_path = NULL;
	const char *keyblock_path = NULL;
	const char *privkey_path = NULL;
	uint8_t *kern = NULL, *kb = NULL, *pk = NULL, *vblock = NULL, *trailer = NULL;
	size_t kern_sz = 0, kb_sz = 0, pk_sz = 0, kern_aligned, pad_sz, blob_sz;
	const unsigned char *pk_der;
	EVP_PKEY *pkey;
	uint8_t zeros[CROS_ALIGN];
	uint8_t body_sig[CROS_RSA2048_SIG_SIZE], preamble_sig[CROS_RSA2048_SIG_SIZE];
	struct cros_vb_kernel_preamble *hdr;
	uint8_t *preamble;
	size_t preamble_sz, preamble_signed_sz;
	int i, out_fd;

	for (i = 2; i < argc; i++) {
		if (strcmp(argv[i], "--keyblock") == 0 && i + 1 < argc)
			keyblock_path = argv[++i];
		else if (strcmp(argv[i], "--signprivate") == 0 && i + 1 < argc)
			privkey_path = argv[++i];
		else if (!in_path)
			in_path = argv[i];
		else if (!out_path)
			out_path = argv[i];
		else
			bb_error_msg_and_die("unexpected argument: %s", argv[i]);
	}

	if (!in_path || !keyblock_path || !privkey_path)
		bb_error_msg_and_die("usage: aimg --sign-cros <kernel> --keyblock <kernel.keyblock> --signprivate <kernel_data_key.vbprivk> [out.img]");

	if (!out_path)
		out_path = "chromeos_signed.img";

	kern = (uint8_t *)magiskboot_read_file(in_path, &kern_sz);
	kb = (uint8_t *)magiskboot_read_file(keyblock_path, &kb_sz);
	pk = (uint8_t *)magiskboot_read_file(privkey_path, &pk_sz);
	if (!kern || !kb || !pk)
		bb_perror_msg_and_die("failed reading ChromeOS signing inputs");
	if (kern_sz == 0 || kb_sz >= CROS_VBLOCK_SIZE || pk_sz <= CROS_PRIVKEY_HDR_SIZE)
		bb_error_msg_and_die("invalid ChromeOS kernel, keyblock, or vbprivk size");

	pk_der = pk + CROS_PRIVKEY_HDR_SIZE;
	pkey = d2i_PrivateKey(EVP_PKEY_RSA, NULL, &pk_der, (long)(pk_sz - CROS_PRIVKEY_HDR_SIZE));
	if (!pkey)
		bb_error_msg_and_die("failed to parse PKCS#1 RSA key in %s", privkey_path);

	kern_aligned = (kern_sz + CROS_ALIGN - 1) & ~(size_t)(CROS_ALIGN - 1);
	pad_sz = kern_aligned - kern_sz;
	blob_sz = kern_aligned + CROS_TRAILER_SIZE;

	memset(zeros, 0, sizeof(zeros));
	trailer = xzalloc(CROS_TRAILER_SIZE);
	trailer[CROS_CONFIG_SIZE + CROS_PARAMS_SIZE] = '\n';

	cros_sign_sha256_evp(pkey, kern, kern_sz, zeros, pad_sz, trailer, CROS_TRAILER_SIZE, body_sig);

	vblock = xzalloc(CROS_VBLOCK_SIZE);
	memcpy(vblock, kb, kb_sz);
	preamble = vblock + kb_sz;
	preamble_sz = CROS_VBLOCK_SIZE - kb_sz;
	preamble_signed_sz = sizeof(*hdr) + CROS_RSA2048_SIG_SIZE;

	hdr = (struct cros_vb_kernel_preamble *)preamble;
	hdr->preamble_size = SWAP_LE32((uint32_t)preamble_sz);
	hdr->preamble_signature.sig_offset = SWAP_LE32((uint32_t)(preamble_signed_sz - offsetof(struct cros_vb_kernel_preamble, preamble_signature)));
	hdr->preamble_signature.sig_size = SWAP_LE32(CROS_RSA2048_SIG_SIZE);
	hdr->preamble_signature.data_size = SWAP_LE32((uint32_t)preamble_signed_sz);
	hdr->header_version_major = SWAP_LE32(2);
	hdr->header_version_minor = SWAP_LE32(2);
	hdr->kernel_version = SWAP_LE32(1);
	hdr->body_load_address = SWAP_LE64(CROS_BODY_LOAD_ADDR);
	hdr->bootloader_address = SWAP_LE64(CROS_BODY_LOAD_ADDR + (uint64_t)(kern_aligned + CROS_CONFIG_SIZE + CROS_PARAMS_SIZE));
	hdr->bootloader_size = SWAP_LE32(CROS_BOOTLOADER_SIZE);
	hdr->body_signature.sig_offset = SWAP_LE32((uint32_t)(sizeof(*hdr) - offsetof(struct cros_vb_kernel_preamble, body_signature)));
	hdr->body_signature.sig_size = SWAP_LE32(CROS_RSA2048_SIG_SIZE);
	hdr->body_signature.data_size = SWAP_LE32((uint32_t)blob_sz);
	hdr->flags = SWAP_LE32(1);

	memcpy(preamble + sizeof(*hdr), body_sig, CROS_RSA2048_SIG_SIZE);
	cros_sign_sha256_evp(pkey, preamble, preamble_signed_sz, NULL, 0, NULL, 0, preamble_sig);
	memcpy(preamble + preamble_signed_sz, preamble_sig, CROS_RSA2048_SIG_SIZE);

	out_fd = xopen3(out_path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
	xwrite(out_fd, vblock, CROS_VBLOCK_SIZE);
	xwrite(out_fd, kern, kern_sz);
	if (pad_sz > 0)
		xwrite(out_fd, zeros, pad_sz);
	xwrite(out_fd, trailer, CROS_TRAILER_SIZE);
	xclose(out_fd);

	printf("Signed ChromeOS kernel (%zu bytes -> %zu bytes) -> %s\n",
		kern_sz, CROS_VBLOCK_SIZE + blob_sz, out_path);

	free(vblock);
	free(trailer);
	EVP_PKEY_free(pkey);
	free(kern);
	free(kb);
	free(pk);
	return 0;
}

/* =========================================================================
 * AVB 2.0 (AVB0 / AVBf) RSA Signing, Footer Generation & Verification
 * ========================================================================= */
#ifndef AVB_ALGORITHM_TYPE_NONE
# define AVB_ALGORITHM_TYPE_NONE           0U
# define AVB_ALGORITHM_TYPE_SHA256_RSA2048 1U
# define AVB_ALGORITHM_TYPE_SHA256_RSA4096 2U
# define AVB_ALGORITHM_TYPE_SHA256_RSA8192 3U
# define AVB_ALGORITHM_TYPE_SHA512_RSA2048 4U
# define AVB_ALGORITHM_TYPE_SHA512_RSA4096 5U
# define AVB_ALGORITHM_TYPE_SHA512_RSA8192 6U
#endif

static uint32_t avb2_parse_alg_name(const char *s)
{
	if (!s || strcmp(s, "NONE") == 0) return AVB_ALGORITHM_TYPE_NONE;
	if (strcmp(s, "SHA256_RSA2048") == 0) return AVB_ALGORITHM_TYPE_SHA256_RSA2048;
	if (strcmp(s, "SHA256_RSA4096") == 0) return AVB_ALGORITHM_TYPE_SHA256_RSA4096;
	if (strcmp(s, "SHA256_RSA8192") == 0) return AVB_ALGORITHM_TYPE_SHA256_RSA8192;
	if (strcmp(s, "SHA512_RSA2048") == 0) return AVB_ALGORITHM_TYPE_SHA512_RSA2048;
	if (strcmp(s, "SHA512_RSA4096") == 0) return AVB_ALGORITHM_TYPE_SHA512_RSA4096;
	if (strcmp(s, "SHA512_RSA8192") == 0) return AVB_ALGORITHM_TYPE_SHA512_RSA8192;
	bb_error_msg_and_die("unsupported AVB algorithm: %s", s);
}

static void avb2_alg_params(uint32_t alg, const EVP_MD **md_out,
			    size_t *hash_sz, size_t *sig_sz)
{
	switch (alg) {
	case AVB_ALGORITHM_TYPE_NONE:
		*md_out = NULL; *hash_sz = 0; *sig_sz = 0; break;
	case AVB_ALGORITHM_TYPE_SHA256_RSA2048:
		*md_out = EVP_sha256(); *hash_sz = 32; *sig_sz = 256; break;
	case AVB_ALGORITHM_TYPE_SHA256_RSA4096:
		*md_out = EVP_sha256(); *hash_sz = 32; *sig_sz = 512; break;
	case AVB_ALGORITHM_TYPE_SHA256_RSA8192:
		*md_out = EVP_sha256(); *hash_sz = 32; *sig_sz = 1024; break;
	case AVB_ALGORITHM_TYPE_SHA512_RSA2048:
		*md_out = EVP_sha512(); *hash_sz = 64; *sig_sz = 256; break;
	case AVB_ALGORITHM_TYPE_SHA512_RSA4096:
		*md_out = EVP_sha512(); *hash_sz = 64; *sig_sz = 512; break;
	case AVB_ALGORITHM_TYPE_SHA512_RSA8192:
		*md_out = EVP_sha512(); *hash_sz = 64; *sig_sz = 1024; break;
	default:
		bb_error_msg_and_die("unknown AVB algorithm type %u", alg);
	}
}

/*
 * Encode an RSA EVP_PKEY into AVB's AvbRSAPublicKeyHeader format:
 *   be32(key_num_bits) || be32(n0inv) || n[key_bytes] || rr[key_bytes]
 * where n0inv = -N^{-1} mod 2^32 and rr = (2^{key_num_bits})^2 mod N.
 */
static uint8_t *avb2_encode_pubkey(EVP_PKEY *pkey, size_t *out_len)
{
	BIGNUM *bn_n = NULL, *bn_r = NULL, *bn_rr = NULL, *bn_2p32 = NULL, *bn_inv = NULL;
	BN_CTX *ctx = BN_CTX_new();
	int key_bits, key_bytes;
	uint32_t n0inv;
	uint8_t *blob;
	uint32_t *hdr;

	if (!ctx)
		bb_error_msg_and_die("BN_CTX_new failed");

#if OPENSSL_VERSION_NUMBER >= 0x30000000L
	if (EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_RSA_N, &bn_n) != 1)
		bb_error_msg_and_die("key is not an RSA key");
#else
	{
		const RSA *rsa = EVP_PKEY_get0_RSA(pkey);
		const BIGNUM *n_ro = NULL;
		if (!rsa)
			bb_error_msg_and_die("key is not an RSA key");
		RSA_get0_key(rsa, &n_ro, NULL, NULL);
		bn_n = BN_dup(n_ro);
	}
#endif

	key_bits = BN_num_bits(bn_n);
	key_bytes = (key_bits + 7) / 8;

	bn_2p32 = BN_new();
	bn_inv = BN_new();
	bn_r = BN_new();
	bn_rr = BN_new();
	BN_set_bit(bn_2p32, 32);
	/* n0inv = (-N^{-1}) mod 2^32 = 2^32 - (N^{-1} mod 2^32) */
	if (!BN_mod_inverse(bn_inv, bn_n, bn_2p32, ctx))
		bb_error_msg_and_die("BN_mod_inverse failed");
	BN_sub(bn_inv, bn_2p32, bn_inv);
	n0inv = (uint32_t)BN_get_word(bn_inv);

	BN_set_bit(bn_r, key_bits);
	BN_mod_sqr(bn_rr, bn_r, bn_n, ctx);

	*out_len = 8U + (size_t)key_bytes * 2U;
	blob = xzalloc(*out_len);
	hdr = (uint32_t *)blob;
	hdr[0] = SWAP_BE32((uint32_t)key_bits);
	hdr[1] = SWAP_BE32(n0inv);
	BN_bn2binpad(bn_n, blob + 8, key_bytes);
	BN_bn2binpad(bn_rr, blob + 8 + key_bytes, key_bytes);

	BN_free(bn_n);
	BN_free(bn_r);
	BN_free(bn_rr);
	BN_free(bn_2p32);
	BN_free(bn_inv);
	BN_CTX_free(ctx);
	return blob;
}

static EVP_PKEY *avb2_decode_pubkey(const uint8_t *blob, size_t len)
{
	uint32_t bits;
	size_t key_bytes;
	BIGNUM *bn_n, *bn_e;
	EVP_PKEY *pkey = NULL;

	if (len < 8)
		return NULL;
	bits = SWAP_BE32(*(const uint32_t *)blob);
	key_bytes = bits / 8U;
	if (key_bytes == 0 || 8U + key_bytes * 2U > len)
		return NULL;

	bn_n = BN_bin2bn(blob + 8, (int)key_bytes, NULL);
	bn_e = BN_new();
	BN_set_word(bn_e, RSA_F4);

#if OPENSSL_VERSION_NUMBER >= 0x30000000L
	{
		OSSL_PARAM_BLD *bld = OSSL_PARAM_BLD_new();
		OSSL_PARAM *params = NULL;
		EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new_from_name(NULL, "RSA", NULL);
		if (bld && pctx && OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_RSA_N, bn_n)
		 && OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_RSA_E, bn_e)) {
			params = OSSL_PARAM_BLD_to_param(bld);
			if (params && EVP_PKEY_fromdata_init(pctx) == 1)
				EVP_PKEY_fromdata(pctx, &pkey, EVP_PKEY_PUBLIC_KEY, params);
			OSSL_PARAM_free(params);
		}
		EVP_PKEY_CTX_free(pctx);
		OSSL_PARAM_BLD_free(bld);
		BN_free(bn_n);
		BN_free(bn_e);
	}
#else
	{
		RSA *rsa = RSA_new();
		if (rsa && RSA_set0_key(rsa, bn_n, bn_e, NULL) == 1) {
			pkey = EVP_PKEY_new();
			if (!pkey || EVP_PKEY_assign_RSA(pkey, rsa) != 1) {
				EVP_PKEY_free(pkey);
				pkey = NULL;
				RSA_free(rsa);
			}
		} else {
			RSA_free(rsa);
			BN_free(bn_n);
			BN_free(bn_e);
		}
	}
#endif
	return pkey;
}

static uint8_t *avb2_assemble_vbmeta(uint32_t alg, EVP_PKEY *pkey,
				     uint32_t flags, uint64_t rollback_idx,
				     uint32_t rollback_loc,
				     const char *release_str,
				     const uint8_t *descs, size_t descs_sz,
				     size_t *out_vb_sz)
{
	const EVP_MD *md = NULL;
	size_t hash_sz = 0, sig_sz = 0, pk_sz = 0;
	uint8_t *pk_blob = NULL, *vb;
	size_t auth_blk_sz, aux_blk_sz, total_sz;
	struct avb_vbmeta_image_header *hdr;
	uint8_t *auth_blk, *aux_blk;
	EVP_MD_CTX *mctx;

	avb2_alg_params(alg, &md, &hash_sz, &sig_sz);
	if (alg != AVB_ALGORITHM_TYPE_NONE) {
		if (!pkey)
			bb_error_msg_and_die("private key required for AVB algorithm %u", alg);
		pk_blob = avb2_encode_pubkey(pkey, &pk_sz);
		if ((size_t)EVP_PKEY_size(pkey) != sig_sz)
			bb_error_msg_and_die("RSA key size (%d bits) does not match AVB algorithm",
				EVP_PKEY_bits(pkey));
	}

	auth_blk_sz = align_to(hash_sz + sig_sz, 64);
	aux_blk_sz = align_to(descs_sz + pk_sz, 64);
	total_sz = sizeof(*hdr) + auth_blk_sz + aux_blk_sz;
	vb = xzalloc(total_sz);

	hdr = (struct avb_vbmeta_image_header *)vb;
	auth_blk = vb + sizeof(*hdr);
	aux_blk = auth_blk + auth_blk_sz;

	memcpy(hdr->magic, AVB_MAGIC, AVB_MAGIC_LEN);
	hdr->required_libavb_version_major = SWAP_BE32(1);
	hdr->required_libavb_version_minor = SWAP_BE32(0);
	hdr->authentication_data_block_size = SWAP_BE64((uint64_t)auth_blk_sz);
	hdr->auxiliary_data_block_size = SWAP_BE64((uint64_t)aux_blk_sz);
	hdr->algorithm_type = SWAP_BE32(alg);
	hdr->hash_offset = SWAP_BE64(0);
	hdr->hash_size = SWAP_BE64((uint64_t)hash_sz);
	hdr->signature_offset = SWAP_BE64((uint64_t)hash_sz);
	hdr->signature_size = SWAP_BE64((uint64_t)sig_sz);
	hdr->descriptors_offset = SWAP_BE64(0);
	hdr->descriptors_size = SWAP_BE64((uint64_t)descs_sz);
	hdr->public_key_offset = SWAP_BE64((uint64_t)descs_sz);
	hdr->public_key_size = SWAP_BE64((uint64_t)pk_sz);
	hdr->rollback_index = SWAP_BE64(rollback_idx);
	hdr->flags = SWAP_BE32(flags);
	hdr->rollback_index_location = SWAP_BE32(rollback_loc);
	if (release_str)
		safe_strncpy((char *)hdr->release_string, release_str, AVB_RELEASE_STRING_SIZE);

	if (descs && descs_sz > 0)
		memcpy(aux_blk, descs, descs_sz);
	if (pk_blob && pk_sz > 0)
		memcpy(aux_blk + descs_sz, pk_blob, pk_sz);
	free(pk_blob);

	if (alg != AVB_ALGORITHM_TYPE_NONE) {
		unsigned int md_len = 0;
		size_t s_len = sig_sz;
		mctx = EVP_MD_CTX_new();
		if (!mctx || EVP_DigestInit_ex(mctx, md, NULL) != 1
		 || EVP_DigestUpdate(mctx, hdr, sizeof(*hdr)) != 1
		 || EVP_DigestUpdate(mctx, aux_blk, aux_blk_sz) != 1
		 || EVP_DigestFinal_ex(mctx, auth_blk, &md_len) != 1)
			bb_error_msg_and_die("AVB2 digest calculation failed");
		EVP_MD_CTX_free(mctx);

		mctx = EVP_MD_CTX_new();
		if (!mctx || EVP_DigestSignInit(mctx, NULL, md, NULL, pkey) != 1
		 || EVP_DigestSignUpdate(mctx, hdr, sizeof(*hdr)) != 1
		 || EVP_DigestSignUpdate(mctx, aux_blk, aux_blk_sz) != 1
		 || EVP_DigestSignFinal(mctx, auth_blk + hash_sz, &s_len) != 1)
			bb_error_msg_and_die("AVB2 RSA signature generation failed");
		EVP_MD_CTX_free(mctx);
	}

	*out_vb_sz = total_sz;
	return vb;
}

static int aimg_avb2_verify_buf(const uint8_t *vb, size_t vb_sz,
				const uint8_t *img_buf, size_t img_orig_sz)
{
	const struct avb_vbmeta_image_header *hdr;
	uint32_t alg, flags;
	uint64_t auth_sz, aux_sz, h_off, h_sz, s_off, s_sz, pk_off, pk_sz, d_off, d_sz;
	const uint8_t *auth_blk, *aux_blk;
	const EVP_MD *md = NULL;
	size_t exp_hsz = 0, exp_ssz = 0;
	bool sig_ok = true, hash_ok = true;

	if (vb_sz < sizeof(*hdr) || memcmp(vb, AVB_MAGIC, AVB_MAGIC_LEN) != 0)
		bb_error_msg_and_die("invalid AVB0 vbmeta header");

	hdr = (const struct avb_vbmeta_image_header *)vb;
	alg = SWAP_BE32(hdr->algorithm_type);
	flags = SWAP_BE32(hdr->flags);
	auth_sz = SWAP_BE64(hdr->authentication_data_block_size);
	aux_sz = SWAP_BE64(hdr->auxiliary_data_block_size);
	h_off = SWAP_BE64(hdr->hash_offset);
	h_sz = SWAP_BE64(hdr->hash_size);
	s_off = SWAP_BE64(hdr->signature_offset);
	s_sz = SWAP_BE64(hdr->signature_size);
	pk_off = SWAP_BE64(hdr->public_key_offset);
	pk_sz = SWAP_BE64(hdr->public_key_size);
	d_off = SWAP_BE64(hdr->descriptors_offset);
	d_sz = SWAP_BE64(hdr->descriptors_size);

	if (sizeof(*hdr) + auth_sz + aux_sz > vb_sz)
		bb_error_msg_and_die("truncated AVB0 vbmeta block");

	auth_blk = vb + sizeof(*hdr);
	aux_blk = auth_blk + auth_sz;
	avb2_alg_params(alg, &md, &exp_hsz, &exp_ssz);

	if (alg != AVB_ALGORITHM_TYPE_NONE) {
		uint8_t calc_hash[64];
		unsigned int md_len = 0;
		EVP_MD_CTX *mctx = EVP_MD_CTX_new();
		EVP_PKEY *pub;

		if (h_off + h_sz > auth_sz || s_off + s_sz > auth_sz || pk_off + pk_sz > aux_sz)
			bb_error_msg_and_die("AVB0 offsets out of bounds");

		EVP_DigestInit_ex(mctx, md, NULL);
		EVP_DigestUpdate(mctx, hdr, sizeof(*hdr));
		EVP_DigestUpdate(mctx, aux_blk, (size_t)aux_sz);
		EVP_DigestFinal_ex(mctx, calc_hash, &md_len);
		EVP_MD_CTX_free(mctx);

		if (h_sz != md_len || memcmp(auth_blk + h_off, calc_hash, md_len) != 0)
			sig_ok = false;

		pub = avb2_decode_pubkey(aux_blk + pk_off, (size_t)pk_sz);
		if (!pub) {
			sig_ok = false;
		} else {
			mctx = EVP_MD_CTX_new();
			if (!mctx || EVP_DigestVerifyInit(mctx, NULL, md, NULL, pub) != 1
			 || EVP_DigestVerifyUpdate(mctx, hdr, sizeof(*hdr)) != 1
			 || EVP_DigestVerifyUpdate(mctx, aux_blk, (size_t)aux_sz) != 1
			 || EVP_DigestVerifyFinal(mctx, auth_blk + s_off, (size_t)s_sz) != 1)
				sig_ok = false;
			EVP_MD_CTX_free(mctx);
			EVP_PKEY_free(pub);
		}
	}

	/* If verifying a partition image with AVBf footer, check HASH descriptors */
	if (img_buf && d_off + d_sz <= aux_sz) {
		uint64_t off = d_off;
		while (off + sizeof(struct avb_descriptor) <= d_off + d_sz) {
			const struct avb_descriptor *d = (const struct avb_descriptor *)(aux_blk + off);
			uint64_t tag = SWAP_BE64(d->tag);
			uint64_t nbf = SWAP_BE64(d->num_bytes_following);
			if (off + sizeof(*d) + nbf > d_off + d_sz)
				break;
			if (tag == AVB_DESCRIPTOR_TAG_HASH) {
				const struct avb_hash_descriptor *hd = (const struct avb_hash_descriptor *)d;
				uint64_t isz = SWAP_BE64(hd->image_size);
				uint32_t nlen = SWAP_BE32(hd->partition_name_len);
				uint32_t slen = SWAP_BE32(hd->salt_len);
				uint32_t dlen = SWAP_BE32(hd->digest_len);
				const uint8_t *salt = (const uint8_t *)hd + sizeof(*hd) + nlen;
				const uint8_t *dig = salt + slen;
				uint8_t calc[64];
				unsigned int clen = 0;
				const EVP_MD *hmd = (strncmp((const char *)hd->hash_algorithm, "sha512", 6) == 0)
							? EVP_sha512() : EVP_sha256();
				EVP_MD_CTX *hm = EVP_MD_CTX_new();
				if (isz > img_orig_sz || dlen > 64) {
					hash_ok = false;
				} else {
					EVP_DigestInit_ex(hm, hmd, NULL);
					if (slen > 0) EVP_DigestUpdate(hm, salt, slen);
					EVP_DigestUpdate(hm, img_buf, (size_t)isz);
					EVP_DigestFinal_ex(hm, calc, &clen);
					if (dlen != clen || memcmp(dig, calc, clen) != 0)
						hash_ok = false;
				}
				EVP_MD_CTX_free(hm);
			}
			off += sizeof(*d) + nbf;
		}
	}

	printf("AVB 2.0 (alg=%u, flags=0x%x): sig=%s%s\n",
		alg, flags,
		(alg == AVB_ALGORITHM_TYPE_NONE) ? "NONE" : (sig_ok ? "VALID" : "INVALID"),
		img_buf ? (hash_ok ? ", hash=VALID" : ", hash=INVALID") : "");

	return (sig_ok && hash_ok) ? 0 : 1;
}

static int aimg_avb2_resign_cmd(const char *target, int argc, char **argv)
{
	const char *key_path = NULL;
	const char *alg_name = "SHA256_RSA2048";
	uint8_t *buf = NULL, *vb;
	size_t sz = 0, vb_sz = 0, vb_off = 0;
	const struct avb_vbmeta_image_header *old_hdr;
	const uint8_t *aux_base;
	uint32_t alg, flags;
	uint64_t d_off, d_sz, rb_idx;
	uint32_t rb_loc;
	EVP_PKEY *pkey;
	int i, fd;

	for (i = 4; i < argc; i++) {
		if (strcmp(argv[i], "--key") == 0 && i + 1 < argc) key_path = argv[++i];
		else if (strcmp(argv[i], "--alg") == 0 && i + 1 < argc) alg_name = argv[++i];
		else bb_error_msg_and_die("unexpected argument: %s", argv[i]);
	}
	if (!key_path)
		bb_error_msg_and_die("usage: aimg --vbmeta <vbmeta.img> resign --key <priv.pem> [--alg SHA256_RSA2048]");

	buf = (uint8_t *)magiskboot_read_file(target, &sz);
	if (!buf)
		bb_perror_msg_and_die("cannot open %s", target);

	if (sz >= sizeof(struct avb_footer)
	 && memcmp(buf + sz - sizeof(struct avb_footer), AVB_FOOTER_MAGIC, AVB_FOOTER_MAGIC_LEN) == 0) {
		const struct avb_footer *ft = (const struct avb_footer *)(buf + sz - sizeof(struct avb_footer));
		vb_off = (size_t)SWAP_BE64(ft->vbmeta_offset);
	}

	if (vb_off + sizeof(*old_hdr) > sz || memcmp(buf + vb_off, AVB_MAGIC, AVB_MAGIC_LEN) != 0)
		bb_error_msg_and_die("%s: no AVB0 vbmeta found", target);

	old_hdr = (const struct avb_vbmeta_image_header *)(buf + vb_off);
	aux_base = (const uint8_t *)old_hdr + sizeof(*old_hdr) + SWAP_BE64(old_hdr->authentication_data_block_size);
	d_off = SWAP_BE64(old_hdr->descriptors_offset);
	d_sz = SWAP_BE64(old_hdr->descriptors_size);
	flags = SWAP_BE32(old_hdr->flags);
	rb_idx = SWAP_BE64(old_hdr->rollback_index);
	rb_loc = SWAP_BE32(old_hdr->rollback_index_location);

	alg = avb2_parse_alg_name(alg_name);
	pkey = aimg_load_privkey(key_path);
	vb = avb2_assemble_vbmeta(alg, pkey, flags, rb_idx, rb_loc,
				  (const char *)old_hdr->release_string,
				  aux_base + d_off, (size_t)d_sz, &vb_sz);

	if (vb_off == 0) {
		fd = xopen3(target, O_WRONLY | O_CREAT | O_TRUNC, 0644);
		xwrite(fd, vb, vb_sz);
		if (sz > vb_sz) {
			uint8_t *pad = xzalloc(sz - vb_sz);
			xwrite(fd, pad, sz - vb_sz);
			free(pad);
		}
		xclose(fd);
	} else {
		if (vb_sz + sizeof(struct avb_footer) > sz - vb_off)
			bb_error_msg_and_die("re-signed vbmeta (%zu) exceeds footer partition slack", vb_sz);
		fd = xopen(target, O_RDWR);
		xlseek(fd, (off_t)vb_off, SEEK_SET);
		xwrite(fd, vb, vb_sz);
		{
			struct avb_footer *ft = (struct avb_footer *)(buf + sz - sizeof(struct avb_footer));
			ft->vbmeta_size = SWAP_BE64((uint64_t)vb_sz);
			xlseek(fd, (off_t)(sz - sizeof(*ft)), SEEK_SET);
			xwrite(fd, ft, sizeof(*ft));
		}
		xclose(fd);
	}

	printf("Re-signed AVB0 vbmeta on %s (%s, %zu bytes)\n", target, alg_name, vb_sz);
	free(vb);
	EVP_PKEY_free(pkey);
	free(buf);
	return 0;
}

static int aimg_avb2_make_cmd(const char *target, int argc, char **argv)
{
	const char *key_path = NULL;
	const char *alg_name = NULL;
	uint32_t flags = 0;
	uint64_t rb_idx = 0;
	uint32_t rb_loc = 0;
	const char *rel = "avbtool 1.3.0 (aimg)";
	uint8_t *vb;
	size_t vb_sz = 0, pad_sz = 4096;
	EVP_PKEY *pkey = NULL;
	uint32_t alg;
	int i, fd;

	for (i = 4; i < argc; i++) {
		if (strcmp(argv[i], "--key") == 0 && i + 1 < argc) key_path = argv[++i];
		else if (strcmp(argv[i], "--alg") == 0 && i + 1 < argc) alg_name = argv[++i];
		else if (strcmp(argv[i], "--flags") == 0 && i + 1 < argc) flags = xatou(argv[++i]);
		else if (strcmp(argv[i], "--rollback_index") == 0 && i + 1 < argc) rb_idx = strtoull(argv[++i], NULL, 0);
		else if (strcmp(argv[i], "--rollback_index_location") == 0 && i + 1 < argc) rb_loc = xatou(argv[++i]);
		else if (strcmp(argv[i], "--padding_size") == 0 && i + 1 < argc) pad_sz = xatou(argv[++i]);
		else bb_error_msg_and_die("unexpected argument: %s", argv[i]);
	}

	if (!alg_name)
		alg_name = key_path ? "SHA256_RSA2048" : "NONE";
	alg = avb2_parse_alg_name(alg_name);
	if (key_path)
		pkey = aimg_load_privkey(key_path);

	vb = avb2_assemble_vbmeta(alg, pkey, flags, rb_idx, rb_loc, rel, NULL, 0, &vb_sz);
	fd = xopen3(target, O_WRONLY | O_CREAT | O_TRUNC, 0644);
	xwrite(fd, vb, vb_sz);
	if (pad_sz > 0 && (vb_sz % pad_sz) != 0) {
		size_t rem = pad_sz - (vb_sz % pad_sz);
		uint8_t *zeros = xzalloc(rem);
		xwrite(fd, zeros, rem);
		free(zeros);
		vb_sz += rem;
	}
	xclose(fd);

	printf("Created AVB0 vbmeta %s (alg=%s, flags=0x%x, %zu bytes)\n",
		target, alg_name, flags, vb_sz);
	free(vb);
	if (pkey) EVP_PKEY_free(pkey);
	return 0;
}

static int aimg_avb2_add_hash_footer_cmd(const char *target, int argc, char **argv)
{
	const char *part_name = "boot";
	const char *key_path = NULL;
	const char *alg_name = NULL;
	uint64_t part_sz = 0;
	uint32_t flags = 0;
	uint8_t *img = NULL, *desc, *vb;
	size_t img_sz = 0, orig_sz, desc_raw_sz, desc_padded_sz, vb_sz = 0, vb_off;
	struct avb_hash_descriptor *hd;
	struct avb_footer ft;
	EVP_PKEY *pkey = NULL;
	EVP_MD_CTX *hm;
	uint8_t digest[32];
	unsigned int dlen = 0;
	uint32_t alg;
	size_t nlen;
	int i, fd;

	for (i = 4; i < argc; i++) {
		if (strcmp(argv[i], "--partition_name") == 0 && i + 1 < argc) part_name = argv[++i];
		else if (strcmp(argv[i], "--partition_size") == 0 && i + 1 < argc) part_sz = strtoull(argv[++i], NULL, 0);
		else if (strcmp(argv[i], "--key") == 0 && i + 1 < argc) key_path = argv[++i];
		else if (strcmp(argv[i], "--alg") == 0 && i + 1 < argc) alg_name = argv[++i];
		else if (strcmp(argv[i], "--flags") == 0 && i + 1 < argc) flags = xatou(argv[++i]);
		else bb_error_msg_and_die("unexpected argument: %s", argv[i]);
	}

	img = (uint8_t *)magiskboot_read_file(target, &img_sz);
	if (!img)
		bb_perror_msg_and_die("cannot open %s", target);

	/* Strip existing AVBf footer if present */
	orig_sz = img_sz;
	if (img_sz >= sizeof(ft)
	 && memcmp(img + img_sz - sizeof(ft), AVB_FOOTER_MAGIC, AVB_FOOTER_MAGIC_LEN) == 0) {
		const struct avb_footer *old_ft = (const struct avb_footer *)(img + img_sz - sizeof(ft));
		uint64_t o = SWAP_BE64(old_ft->original_image_size);
		if (o <= img_sz - sizeof(ft))
			orig_sz = (size_t)o;
	}

	nlen = strlen(part_name);
	desc_raw_sz = sizeof(*hd) + nlen + 32;
	desc_padded_sz = align_to(desc_raw_sz, 8);
	desc = xzalloc(desc_padded_sz);
	hd = (struct avb_hash_descriptor *)desc;
	hd->parent.tag = SWAP_BE64(AVB_DESCRIPTOR_TAG_HASH);
	hd->parent.num_bytes_following = SWAP_BE64((uint64_t)(desc_padded_sz - sizeof(struct avb_descriptor)));
	hd->image_size = SWAP_BE64((uint64_t)orig_sz);
	safe_strncpy((char *)hd->hash_algorithm, "sha256", sizeof(hd->hash_algorithm));
	hd->partition_name_len = SWAP_BE32((uint32_t)nlen);
	hd->salt_len = SWAP_BE32(0);
	hd->digest_len = SWAP_BE32(32);
	hd->flags = SWAP_BE32(0);
	memcpy(desc + sizeof(*hd), part_name, nlen);

	hm = EVP_MD_CTX_new();
	EVP_DigestInit_ex(hm, EVP_sha256(), NULL);
	EVP_DigestUpdate(hm, img, orig_sz);
	EVP_DigestFinal_ex(hm, digest, &dlen);
	EVP_MD_CTX_free(hm);
	memcpy(desc + sizeof(*hd) + nlen, digest, 32);

	if (!alg_name)
		alg_name = key_path ? "SHA256_RSA2048" : "NONE";
	alg = avb2_parse_alg_name(alg_name);
	if (key_path)
		pkey = aimg_load_privkey(key_path);

	vb = avb2_assemble_vbmeta(alg, pkey, flags, 0, 0, "avbtool 1.3.0 (aimg)",
				  desc, desc_padded_sz, &vb_sz);

	vb_off = align_to(orig_sz, 4096);
	if (part_sz == 0)
		part_sz = align_to(vb_off + vb_sz + sizeof(ft), 4096);
	if (vb_off + vb_sz + sizeof(ft) > part_sz)
		bb_error_msg_and_die("partition_size %llu too small (need >= %zu)",
			(unsigned long long)part_sz, vb_off + vb_sz + sizeof(ft));

	memset(&ft, 0, sizeof(ft));
	memcpy(ft.magic, AVB_FOOTER_MAGIC, AVB_FOOTER_MAGIC_LEN);
	ft.version_major = SWAP_BE32(1);
	ft.version_minor = SWAP_BE32(0);
	ft.original_image_size = SWAP_BE64((uint64_t)orig_sz);
	ft.vbmeta_offset = SWAP_BE64((uint64_t)vb_off);
	ft.vbmeta_size = SWAP_BE64((uint64_t)vb_sz);

	fd = xopen3(target, O_WRONLY | O_CREAT | O_TRUNC, 0644);
	xwrite(fd, img, orig_sz);
	if (vb_off > orig_sz) {
		uint8_t *z = xzalloc(vb_off - orig_sz);
		xwrite(fd, z, vb_off - orig_sz);
		free(z);
	}
	xwrite(fd, vb, vb_sz);
	if ((size_t)part_sz > vb_off + vb_sz + sizeof(ft)) {
		size_t pad = (size_t)part_sz - (vb_off + vb_sz + sizeof(ft));
		uint8_t *z = xzalloc(pad);
		xwrite(fd, z, pad);
		free(z);
	}
	xwrite(fd, &ft, sizeof(ft));
	xclose(fd);

	printf("Added AVB2 hash footer to %s (part=%s, orig=%zu, vbmeta=%zu, total=%llu)\n",
		target, part_name, orig_sz, vb_sz, (unsigned long long)part_sz);

	free(vb);
	free(desc);
	if (pkey) EVP_PKEY_free(pkey);
	free(img);
	return 0;
}

static int aimg_avb2_erase_footer_cmd(const char *target)
{
	uint8_t *img = NULL;
	size_t img_sz = 0, orig_sz;
	const struct avb_footer *ft;
	int fd;

	img = (uint8_t *)magiskboot_read_file(target, &img_sz);
	if (!img)
		bb_perror_msg_and_die("cannot open %s", target);
	if (img_sz < sizeof(*ft)
	 || memcmp(img + img_sz - sizeof(*ft), AVB_FOOTER_MAGIC, AVB_FOOTER_MAGIC_LEN) != 0) {
		free(img);
		bb_error_msg_and_die("%s: no AVBf footer found", target);
	}
	ft = (const struct avb_footer *)(img + img_sz - sizeof(*ft));
	orig_sz = (size_t)SWAP_BE64(ft->original_image_size);
	if (orig_sz > img_sz - sizeof(*ft)) {
		free(img);
		bb_error_msg_and_die("%s: invalid AVBf original_image_size", target);
	}

	fd = xopen(target, O_WRONLY);
	if (ftruncate(fd, (off_t)orig_sz) < 0)
		bb_perror_msg_and_die("ftruncate");
	xclose(fd);
	free(img);
	printf("Erased AVB2 footer on %s (truncated %zu -> %zu bytes)\n", target, img_sz, orig_sz);
	return 0;
}