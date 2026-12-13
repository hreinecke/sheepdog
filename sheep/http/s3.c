/*
 * Copyright (C) 2013 MORITA Kazutaka <morita.kazutaka@gmail.com>
 *
 * This program is free software; you can redistribute it and/or
 * modify it under the terms of the GNU General Public License version
 * 2 as published by the Free Software Foundation.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program. If not, see <http://www.gnu.org/licenses/>.
 */

#include "http.h"
#include "strbuf.h"

#define MAX_BUCKET_LISTING 1000

/* The sheepdog account the buckets are stored in */
#define S3_ACCOUNT "s3"

#define S3_XML_HEADER "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\r\n"
#define S3_XMLNS "xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\""

static void s3_add_xml_escaped(struct strbuf *buf, const char *str)
{
	for (; *str; str++) {
		switch (*str) {
		case '&':
			strbuf_addstr(buf, "&amp;");
			break;
		case '<':
			strbuf_addstr(buf, "&lt;");
			break;
		case '>':
			strbuf_addstr(buf, "&gt;");
			break;
		default:
			strbuf_addch(buf, *str);
			break;
		}
	}
}

/*
 * Send the response with 'status' and the document in 'buf'.  Nothing is sent
 * if the response was started already, eg by kv_read_object().
 */
static void s3_write_response(struct http_request *req, enum http_status status,
			      const struct strbuf *buf)
{
	if (req->status != UNKNOWN)
		return;
	req->data_length = buf->len;
	http_response_header(req, status);
	http_request_write(req, buf->buf, buf->len);
}

static void s3_write_err_response(struct http_request *req,
				  enum http_status status, const char *code,
				  const char *desc)
{
	struct strbuf buf = STRBUF_INIT;

	strbuf_addf(&buf, S3_XML_HEADER "<Error>\r\n"
		    "<Code>%s</Code>\r\n<Message>%s</Message>\r\n"
		    "</Error>\r\n", code, desc);
	s3_write_response(req, status, &buf);
	strbuf_release(&buf);
}

static void s3_internal_error(struct http_request *req, int ret)
{
	sd_err("%s: %s", str_http_req(req), sd_strerror(ret));
	s3_write_err_response(req, INTERNAL_SERVER_ERROR, "InternalError",
			      "We encountered an internal error. "
			      "Please try again.");
}

static void s3_no_such_bucket(struct http_request *req)
{
	s3_write_err_response(req, NOT_FOUND, "NoSuchBucket",
			      "The specified bucket does not exist");
}

static void s3_no_such_key(struct http_request *req)
{
	s3_write_err_response(req, NOT_FOUND, "NoSuchKey",
			      "The resource you requested does not exist");
}

/* Operations on the Service */

static void s3_get_service_cb(const char *bucket, void *opaque)
{
	struct strbuf *buf = opaque;

	strbuf_addstr(buf, "<Bucket><Name>");
	s3_add_xml_escaped(buf, bucket);
	strbuf_addstr(buf, "</Name></Bucket>\r\n");
}

static void s3_get_service(struct http_request *req)
{
	struct strbuf buf = STRBUF_INIT;
	int ret;

	strbuf_addstr(&buf, S3_XML_HEADER
		      "<ListAllMyBucketsResult " S3_XMLNS ">\r\n<Buckets>\r\n");
	ret = kv_iterate_bucket(S3_ACCOUNT, s3_get_service_cb, &buf);
	switch (ret) {
	case SD_RES_SUCCESS:
	case SD_RES_NO_VDI:
		/* no bucket was created yet */
		strbuf_addstr(&buf, "</Buckets></ListAllMyBucketsResult>\r\n");
		s3_write_response(req, OK, &buf);
		break;
	default:
		s3_internal_error(req, ret);
		break;
	}
	strbuf_release(&buf);
}

/* Operations on Buckets */

static void s3_head_bucket(struct http_request *req, const char *bucket)
{
	http_response_header(req, NOT_IMPLEMENTED);
}

static void s3_get_bucket_cb(const char *object, void *opaque)
{
	struct strbuf *buf = opaque;

	strbuf_addstr(buf, "<Contents><Key>");
	s3_add_xml_escaped(buf, object);
	strbuf_addstr(buf, "</Key></Contents>\r\n");
}

static void s3_get_bucket(struct http_request *req, const char *bucket)
{
	struct strbuf buf = STRBUF_INIT;
	int ret;

	strbuf_addstr(&buf, S3_XML_HEADER "<ListBucketResult " S3_XMLNS
		      ">\r\n<Name>");
	s3_add_xml_escaped(&buf, bucket);
	strbuf_addstr(&buf, "</Name>\r\n");
	ret = kv_iterate_object(S3_ACCOUNT, bucket, s3_get_bucket_cb, &buf);
	switch (ret) {
	case SD_RES_SUCCESS:
		strbuf_addstr(&buf, "</ListBucketResult>\r\n");
		s3_write_response(req, OK, &buf);
		break;
	case SD_RES_NO_VDI:
		s3_no_such_bucket(req);
		break;
	default:
		s3_internal_error(req, ret);
		break;
	}
	strbuf_release(&buf);
}

static void s3_put_bucket(struct http_request *req, const char *bucket)
{
	int ret;

	ret = kv_create_bucket(S3_ACCOUNT, bucket);
	if (ret == SD_RES_NO_VDI) {
		/* the first bucket: create the account for the buckets */
		ret = kv_create_account(S3_ACCOUNT);
		if (ret == SD_RES_SUCCESS || ret == SD_RES_VDI_EXIST)
			ret = kv_create_bucket(S3_ACCOUNT, bucket);
	}
	switch (ret) {
	case SD_RES_SUCCESS:
		http_response_header(req, OK);
		break;
	case SD_RES_VDI_EXIST:
		s3_write_err_response(req, CONFLICT, "BucketAlreadyExists",
			"The requested bucket name is not available");
		break;
	default:
		s3_internal_error(req, ret);
		break;
	}
}

static void s3_post_bucket(struct http_request *req, const char *bucket)
{
	http_response_header(req, NOT_IMPLEMENTED);
}

static void s3_delete_bucket(struct http_request *req, const char *bucket)
{
	int ret;

	ret = kv_delete_bucket(S3_ACCOUNT, bucket);
	switch (ret) {
	case SD_RES_SUCCESS:
		http_response_header(req, NO_CONTENT);
		break;
	case SD_RES_NO_VDI:
	case SD_RES_NO_OBJ:
		s3_no_such_bucket(req);
		break;
	case SD_RES_VDI_NOT_EMPTY:
		s3_write_err_response(req, CONFLICT, "BucketNotEmpty",
			"The bucket you tried to delete is not empty");
		break;
	default:
		s3_internal_error(req, ret);
		break;
	}
}

/* Operations on Objects */

static void s3_head_object(struct http_request *req, const char *bucket,
			   const char *object)
{
	http_response_header(req, NOT_IMPLEMENTED);
}

static void s3_get_object(struct http_request *req, const char *bucket,
			  const char *object)
{
	int ret;

	/* sends the response itself if it finds the object */
	ret = kv_read_object(req, S3_ACCOUNT, bucket, object);
	switch (ret) {
	case SD_RES_SUCCESS:
		break;
	case SD_RES_NO_VDI:
		s3_no_such_bucket(req);
		break;
	case SD_RES_NO_OBJ:
		s3_no_such_key(req);
		break;
	case SD_RES_INVALID_PARMS:
		s3_write_err_response(req, REQUEST_RANGE_NOT_SATISFIABLE,
			"InvalidRange", "The requested range cannot be "
			"satisfied");
		break;
	default:
		s3_internal_error(req, ret);
		break;
	}
}

static void s3_put_object(struct http_request *req, const char *bucket,
			  const char *object)
{
	int ret;

	ret = kv_create_object(req, S3_ACCOUNT, bucket, object);
	switch (ret) {
	case SD_RES_SUCCESS:
		http_response_header(req, OK);
		break;
	case SD_RES_NO_VDI:
		s3_no_such_bucket(req);
		break;
	case SD_RES_NO_SPACE:
		s3_write_err_response(req, SERVICE_UNAVAILABLE, "SlowDown",
			"Please reduce your request rate");
		break;
	default:
		s3_internal_error(req, ret);
		break;
	}
}

static void s3_post_object(struct http_request *req, const char *bucket,
			   const char *object)
{
	http_response_header(req, NOT_IMPLEMENTED);
}

static void s3_delete_object(struct http_request *req, const char *bucket,
			     const char *object)
{
	int ret;

	ret = kv_delete_object(S3_ACCOUNT, bucket, object, req->force);
	switch (ret) {
	case SD_RES_SUCCESS:
	case SD_RES_NO_OBJ:
		/* like S3, deleting a key which doesn't exist succeeds */
		http_response_header(req, NO_CONTENT);
		break;
	case SD_RES_NO_VDI:
		s3_no_such_bucket(req);
		break;
	case SD_RES_INCOMPLETE:
		s3_write_err_response(req, CONFLICT, "OperationAborted",
			"The object is still being uploaded");
		break;
	default:
		s3_internal_error(req, ret);
		break;
	}
}

/* S3 driver interfaces */

static int s3_init(const char *option)
{
	return 0;
}

/*
 * The S3 API is served below /<prefix>/s3 (see http_strip_prefix()):
 * requests for other paths are left to the other drivers, eg Swift.
 */
#define S3_API		"s3"

static void s3_handle_request(struct http_request *req,
			      void (*s_handler)(struct http_request *req),
			      void (*b_handler)(struct http_request *req,
						const char *bucket),
			      void (*o_handler)(struct http_request *req,
						const char *bucket,
						const char *object))
{
	const char *path = http_strip_prefix(req->uri);
	char *args[3] = {};
	char *api, *bucket, *object;

	if (!path)
		/* not for us, req->status stays UNKNOWN */
		return;

	split_path(path, ARRAY_SIZE(args), args);

	api = args[0];
	bucket = args[1];
	object = args[2];

	if (!api || strcmp(api, S3_API))
		/* not for us either */
		goto out;

	sd_info("%s", str_http_req(req));

	if (bucket == NULL) {
		if (s_handler) {
			sd_info("service operation");
			s_handler(req);
		}
	} else if (object == NULL) {
		sd_info("bucket operation, %s", bucket);
		b_handler(req, bucket);
	} else {
		sd_info("object operation, %s, %s", bucket, object);
		o_handler(req, bucket, object);
	}

	sd_info("%s", str_http_req(req));
out:
	free(api);
	free(bucket);
	free(object);
}

static void s3_head(struct http_request *req)
{
	s3_handle_request(req, NULL, s3_head_bucket, s3_head_object);
}

static void s3_get(struct http_request *req)
{
	s3_handle_request(req, s3_get_service, s3_get_bucket, s3_get_object);
}

static void s3_put(struct http_request *req)
{
	s3_handle_request(req, NULL, s3_put_bucket, s3_put_object);
}

static void s3_post(struct http_request *req)
{
	s3_handle_request(req, NULL, s3_post_bucket, s3_post_object);
}

static void s3_delete(struct http_request *req)
{
	s3_handle_request(req, NULL, s3_delete_bucket, s3_delete_object);
}

static struct http_driver hdrv_s3 = {
	.name	= "s3",

	.init	= s3_init,
	.head	= s3_head,
	.get	= s3_get,
	.put	= s3_put,
	.post	= s3_post,
	.delete	= s3_delete,
};

hdrv_register(hdrv_s3);
