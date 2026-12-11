// SPDX-License-Identifier: LGPL-2.1-or-later
/*
 * This file is part of libnvme.
 * Copyright (c) 2020 Western Digital Corporation or its affiliates.
 *
 * Authors: Keith Busch <keith.busch@wdc.com>
 *	    Chaitanya Kulkarni <chaitanya.kulkarni@wdc.com>
 *	    Daniel Wagner <dwagner@suse.de>
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>

/**
 * DOC: crypto.h
 *
 * crypto utility functions
 */
/**
 * enum nvme_hmac_alg - HMAC algorithm
 * @NVME_HMAC_ALG_NONE:	No HMAC algorithm
 * @NVME_HMAC_ALG_SHA2_256:	SHA2-256
 * @NVME_HMAC_ALG_SHA2_384:	SHA2-384
 * @NVME_HMAC_ALG_SHA2_512:	SHA2-512
 */
enum nvme_hmac_alg {
	NVME_HMAC_ALG_NONE	= 0,
	NVME_HMAC_ALG_SHA2_256	= 1,
	NVME_HMAC_ALG_SHA2_384	= 2,
	NVME_HMAC_ALG_SHA2_512	= 3,
};

int nvme_dhchap_hash_len(enum nvme_hmac_alg hmac);

/**
 * nvme_gen_dhchap_key() - DH-HMAC-CHAP key generation
 * @hostnqn:	Host NVMe Qualified Name
 * @hmac:	HMAC algorithm
 * @key_len:	Output key length
 * @secret:	Secret to used for digest
 * @key:	Generated DH-HMAC-CHAP key
 *
 * Return: If key generation was successful the function returns 0 or
 * a negative error code otherwise.
 */
int nvme_gen_dhchap_key(const char *hostnqn, enum nvme_hmac_alg hmac,
		unsigned int key_len, unsigned char *secret,
		unsigned char *key);

/**
 * nvme_derive_tls_key() - Derive NVMe TLS key
 * @hostnqn:	Host NVMe Qualified Name
 * @subsysnqn:	Subsystem NVMe Qualified Name
 * @version:	Key version to use
 * @hmac:	HMAC algorithm
 * @configured_key:	Configured key data to derive the key from
 * @key_len:	Length of @configured_key
 * @identity:	TLS identity to return
 * @retained_key: Retained key data to return
 *
 * Derives a 'retained' TLS key as specified in NVMe TCP specification and
 * generate the corresponding TLS identity.
 *
 * It is the responsibility of the caller to free the returned @identity
 * and @retained_key data.
 *
 * Return: 0 on success, negative error code otherwise.
 */
int nvme_derive_tls_key(const char *hostnqn, const char *subsysnqn,
		int version, int hmac, unsigned char *configured_key,
		int key_len, char **identity, unsigned char **retained_key);

/**
 * nvme_derive_generated_tls_key() - Derive NVMe TLS key from a generated PSK
 * @hostnqn:	Host NVMe Qualified Name
 * @subsysnqn:	Subsystem NVMe Qualified Name
 * @hmac:	HMAC algorithm, the hash of the DH-HMAC-CHAP transaction
 * @generated:	Generated PSK of secure channel concatenation
 * @key_len:	Length of @generated, the length of the hash
 * @identity:	TLS identity to return, 'NVMe1G<hmac> <hostnqn> <subsysnqn>
 *		<digest>'
 * @tls_key:	TLS PSK to return, @key_len bytes
 *
 * Derives the TLS PSK and its identity from the PSK which DH-HMAC-CHAP
 * generated for secure channel concatenation, as specified in the NVMe
 * TCP specification; unlike nvme_derive_tls_key(), the input PSK is used
 * as is.
 *
 * It is the responsibility of the caller to free the returned @identity
 * and @tls_key data.
 *
 * Return: 0 on success, negative error code otherwise.
 */
int nvme_derive_generated_tls_key(const char *hostnqn, const char *subsysnqn,
		int hmac, unsigned char *generated, int key_len,
		char **identity, unsigned char **tls_key);

/**
 * nvme_export_tls_key() - Export a TLS pre-shared key
 * @version:	Indicated the representation of the TLS PSK
 * @hmac:	HMAC algorithm used to transfor the configured PSK
 *		in a retained PSK
 * @key_data:	Raw data of the key
 * @key_len:	Length of @key_data
 * @identity:	TLS identity to return
 *
 * Returns @key_data in the PSK Interchange format as defined in section
 * 3.6.1.5 of the NVMe TCP Transport specification.
 *
 * It is the responsibility of the caller to free the returned
 * string.
 *
 * Return: 0 on success, negative error code otherwise.
 */
int nvme_export_tls_key(unsigned char version, unsigned char hmac,
		const unsigned char *key_data,
		size_t key_len, char **identity);

/**
 * nvme_import_tls_key() - Import a TLS key
 * @encoded_key:	TLS key in PSK interchange format
 * @version:		Indicated the representation of the TLS PSK
 * @hmac:		HMAC algorithm used to transfor the configured
 *			PSK in a retained PSK
 * @key_len:		Length of the resulting key data
 * @key:		Key serial to return
 *
 * Imports @key_data in the PSK Interchange format as defined in section
 * 3.6.1.5 of the NVMe TCP Transport specification.
 *
 * It is the responsibility of the caller to free the returned string.
 *
 * Return: 0 on success, negative error code otherwise.
 */
int nvme_import_tls_key(const char *encoded_key,
		unsigned char *version, unsigned char *hmac,
		size_t *key_len, unsigned char **key);
