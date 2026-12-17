// SPDX-License-Identifier: GPL-2.0-only
/*
 * Local, interactive provisioner for the xPON serial number and PLOAM
 * password. The password never appears in argv, UCI, logs, or a temporary
 * file with permissive mode.
 */
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <termios.h>
#include <unistd.h>

#include "airoha_xpon_uapi.h"
#include "omci_inventory.h"

#define DEFAULT_IDENTITY_PATH "/etc/xpond/identity"

static void clear(void *pointer, size_t length)
{
	volatile unsigned char *bytes = pointer;

	while (length--)
		*bytes++ = 0;
}

static int read_line(const char *prompt, char *buffer, size_t size,
			     int hide_input)
{
	struct termios original;
	struct termios hidden;
	int restore = 0;
	size_t length;

	if (!isatty(STDIN_FILENO))
		return -ENOTTY;
	fputs(prompt, stderr);
	fflush(stderr);
	if (hide_input) {
		if (tcgetattr(STDIN_FILENO, &original))
			return -errno;
		hidden = original;
		hidden.c_lflag &= ~(ECHO | ECHONL);
		if (tcsetattr(STDIN_FILENO, TCSAFLUSH, &hidden))
			return -errno;
		restore = 1;
	}
	if (!fgets(buffer, size, stdin)) {
		int error = ferror(stdin) ? -errno : -EIO;

		if (restore)
			tcsetattr(STDIN_FILENO, TCSAFLUSH, &original);
		fputc('\n', stderr);
		return error;
	}
	if (restore) {
		tcsetattr(STDIN_FILENO, TCSAFLUSH, &original);
		fputc('\n', stderr);
	}
	length = strcspn(buffer, "\r\n");
	if (!buffer[length])
		return -E2BIG;
	buffer[length] = '\0';
	return 0;
}

static int hex_value(char character)
{
	if (character >= '0' && character <= '9')
		return character - '0';
	if (character >= 'a' && character <= 'f')
		return character - 'a' + 10;
	if (character >= 'A' && character <= 'F')
		return character - 'A' + 10;
	return -1;
}

static int parse_value(const char *input, unsigned char *output, size_t length)
{
	size_t index;

	if (!strncmp(input, "hex:", 4)) {
		input += 4;
		if (strlen(input) != length * 2)
			return -EINVAL;
		for (index = 0; index < length; index++) {
			int high = hex_value(input[index * 2]);
			int low = hex_value(input[index * 2 + 1]);

			if (high < 0 || low < 0)
				return -EINVAL;
			output[index] = high << 4 | low;
		}
		return 0;
	}
	if (strlen(input) != length)
		return -EINVAL;
	for (index = 0; index < length; index++) {
		unsigned char value = input[index];

		if (value < 0x20 || value > 0x7e)
			return -EINVAL;
		output[index] = value;
	}
	return 0;
}

static int parse_gpon_serial(const char *input, unsigned char *output)
{
	size_t index;
	int ret;

	if (!strncmp(input, "hex:", 4)) {
		ret = parse_value(input, output, AIROHA_XPON_SERIAL_LEN);
		if (ret)
			return ret;
		for (index = 0; index < 4; index++)
			if (output[index] < 0x21 || output[index] > 0x7e)
				return -EINVAL;
		return 0;
	}
	if (strlen(input) != 12)
		return -EINVAL;
	for (index = 0; index < 4; index++) {
		unsigned char value = input[index];

		if (value < 0x21 || value > 0x7e)
			return -EINVAL;
		output[index] = value;
	}
	for (index = 0; index < 4; index++) {
		int high = hex_value(input[4 + index * 2]);
		int low = hex_value(input[5 + index * 2]);

		if (high < 0 || low < 0)
			return -EINVAL;
		output[4 + index] = high << 4 | low;
	}
	return 0;
}

static int parse_padded_value(const char *input, unsigned char *output,
	size_t length)
{
	size_t input_length;
	size_t index;

	if (!strncmp(input, "hex:", 4))
		return parse_value(input, output, length);
	input_length = strlen(input);
	if (!input_length || input_length > length)
		return -EINVAL;
	for (index = 0; index < input_length; index++) {
		unsigned char value = input[index];

		if (value < 0x20 || value > 0x7e)
			return -EINVAL;
	}
	memset(output, 0, length);
	memcpy(output, input, input_length);
	return 0;
}

static int parse_ploam_password(const char *input, unsigned char *output,
	size_t length)
{
	size_t input_length;
	size_t index;

	if (!strncmp(input, "hex:", 4))
		return parse_value(input, output, length);
	input_length = strlen(input);
	if (!input_length || input_length > length)
		return -EINVAL;
	for (index = 0; index < input_length; index++) {
		unsigned char value = input[index];

		/* The value is serialized as hex into a root-only file and never
		 * evaluated by a shell.  Rejecting punctuation would needlessly make
		 * valid per-line credentials incompatible with the stock 10-byte
		 * printable slot. */
		if (value < 0x20 || value > 0x7e)
			return -EINVAL;
	}
	memset(output, 0, length);
	memcpy(output, input, input_length);
	return 0;
}

static int write_all(int fd, const void *data, size_t length)
{
	const unsigned char *cursor = data;

	while (length) {
		ssize_t written = write(fd, cursor, length);

		if (written < 0) {
			if (errno == EINTR)
				continue;
			return -errno;
		}
		if (!written)
			return -EIO;
		cursor += written;
		length -= written;
	}
	return 0;
}

static int append_hex_field(char *contents, size_t capacity, size_t *offset,
	const char *name, const unsigned char *value, size_t length)
{
	size_t index;
	int written;

	written = snprintf(contents + *offset, capacity - *offset, "%s=", name);
	if (written < 0 || (size_t)written >= capacity - *offset)
		return -EOVERFLOW;
	*offset += written;
	for (index = 0; index < length; index++) {
		written = snprintf(contents + *offset, capacity - *offset,
			"%02x", value[index]);
		if (written != 2 || (size_t)written >= capacity - *offset)
			return -EOVERFLOW;
		*offset += written;
	}
	if (*offset + 1 >= capacity)
		return -EOVERFLOW;
	contents[(*offset)++] = '\n';
	contents[*offset] = '\0';
	return 0;
}

/*
 * strict != 0 is used only for the directory that will actually hold the
 * secret: it must be root-owned AND not group/other-writable.  Ancestor
 * components (notably "/" and "/etc") are validated with strict == 0 — root
 * ownership is still required (an unprivileged user must not be able to
 * interpose a path component) but their group/other write bits are not
 * policed.  The board's initramfs mounts "/" as a tmpfs at 01777
 * (drwxrwxrwt — world-writable + sticky), so enforcing the writable check on
 * every ancestor rejected an otherwise valid /etc/xpond and broke provisioning
 * with EPERM ("Không thể ghi ...").  /etc is 0755, /etc/xpond is 0700.
 */
static int validate_secure_directory(int fd, int strict)
{
	struct stat status;

	if (fstat(fd, &status))
		return -errno;
	if (!S_ISDIR(status.st_mode) || status.st_uid != 0)
		return -EPERM;
	if (strict && (status.st_mode & 0022))
		return -EPERM;
	return 0;
}

static int open_secure_parent(const char *destination, char *name,
	size_t name_capacity)
{
	char parent[PATH_MAX];
	char *component;
	char *save;
	char *slash;
	int fd;
	int ret;

	if (!destination || destination[0] != '/' || strstr(destination, "//") ||
	    strlen(destination) >= sizeof(parent))
		return -EINVAL;
	memcpy(parent, destination, strlen(destination) + 1);
	slash = strrchr(parent, '/');
	if (!slash || !slash[1] || !strcmp(slash + 1, ".") ||
	    !strcmp(slash + 1, "..") || strlen(slash + 1) >= name_capacity)
		return -EINVAL;
	memcpy(name, slash + 1, strlen(slash + 1) + 1);
	if (slash == parent)
		parent[1] = '\0';
	else
		*slash = '\0';

	fd = open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
	if (fd < 0)
		return -errno;
	ret = validate_secure_directory(fd, 0);
	if (ret)
		goto out;
	if (!strcmp(parent, "/"))
		return fd;
	for (component = strtok_r(parent + 1, "/", &save); component;
	     component = strtok_r(NULL, "/", &save)) {
		int next;

		if (!strcmp(component, ".") || !strcmp(component, "..")) {
			ret = -EINVAL;
			goto out;
		}
		next = openat(fd, component,
			O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
		if (next < 0) {
			ret = -errno;
			goto out;
		}
		ret = validate_secure_directory(next, 0);
		if (ret) {
			close(next);
			goto out;
		}
		close(fd);
		fd = next;
	}
	return fd;
out:
	close(fd);
	return ret;
}

static int validate_existing_destination(int directory_fd, const char *name)
{
	struct stat status;

	if (fstatat(directory_fd, name, &status, AT_SYMLINK_NOFOLLOW)) {
		if (errno == ENOENT)
			return 0;
		return -errno;
	}
	if (!S_ISREG(status.st_mode) || status.st_uid != 0 ||
	    (status.st_mode & 0077))
		return -EPERM;
	return 0;
}

static int write_identity(const char *destination, const unsigned char *serial,
	const unsigned char *password, int ctc_enabled,
	const unsigned char *operator_id, const unsigned char *loid,
	const unsigned char *ctc_password)
{
	char contents[256] = { 0 };
	char name[NAME_MAX + 1];
	char temporary[NAME_MAX + 1] = { 0 };
	size_t length = 0;
	unsigned int attempt;
	int directory_fd = -1;
	int fd = -1;
	int ret = 0;
	bool temporary_created = false;

	directory_fd = open_secure_parent(destination, name, sizeof(name));
	if (directory_fd < 0)
		return directory_fd;
	/* The immediate parent that will hold the identity must additionally
	 * not be group/other-writable (ancestors were only checked for root
	 * ownership during the walk). */
	ret = validate_secure_directory(directory_fd, 1);
	if (ret)
		goto out;
	ret = validate_existing_destination(directory_fd, name);
	if (ret)
		goto out;
	for (attempt = 0; attempt < 128; attempt++) {
		int written = snprintf(temporary, sizeof(temporary),
			".xpon-provision.%ld.%u", (long)getpid(), attempt);

		if (written < 0 || (size_t)written >= sizeof(temporary)) {
			ret = -ENAMETOOLONG;
			goto out;
		}
		fd = openat(directory_fd, temporary,
			O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW,
			0600);
		if (fd >= 0) {
			temporary_created = true;
			break;
		}
		if (errno != EEXIST) {
			ret = -errno;
			goto out;
		}
	}
	if (fd < 0) {
		ret = -EEXIST;
		goto out;
	}
	ret = append_hex_field(contents, sizeof(contents), &length,
		"serial_hex", serial, AIROHA_XPON_SERIAL_LEN);
	if (!ret)
		ret = append_hex_field(contents, sizeof(contents), &length,
			"password_hex", password, AIROHA_XPON_PASSWORD_LEN);
	if (!ret && ctc_enabled) {
		const char enabled[] = "ctc_loid_enable=1\n";

		if (sizeof(enabled) - 1 >= sizeof(contents) - length)
			ret = -EOVERFLOW;
		else {
			memcpy(contents + length, enabled, sizeof(enabled) - 1);
			length += sizeof(enabled) - 1;
		}
	}
	if (!ret && ctc_enabled)
		ret = append_hex_field(contents, sizeof(contents), &length,
			"ctc_operator_hex", operator_id,
			OMCI_CTC_OPERATOR_LENGTH);
	if (!ret && ctc_enabled)
		ret = append_hex_field(contents, sizeof(contents), &length,
			"ctc_loid_hex", loid, OMCI_CTC_LOID_LENGTH);
	if (!ret && ctc_enabled)
		ret = append_hex_field(contents, sizeof(contents), &length,
			"ctc_password_hex", ctc_password,
			OMCI_CTC_PASSWORD_LENGTH);
	if (ret)
		goto out;
	ret = write_all(fd, contents, length);
	if (ret)
		goto out;
	if (fsync(fd)) {
		ret = -errno;
		goto out;
	}
	if (close(fd)) {
		ret = -errno;
		fd = -1;
		goto out;
	}
	fd = -1;
	if (renameat(directory_fd, temporary, directory_fd, name)) {
		ret = -errno;
		goto out;
	}
	temporary_created = false;
	if (fsync(directory_fd))
		ret = -errno;
out:
	clear(contents, sizeof(contents));
	if (fd >= 0)
		(void)close(fd);
	if (directory_fd >= 0 && temporary_created)
		(void)unlinkat(directory_fd, temporary, 0);
	if (directory_fd >= 0 && close(directory_fd) && !ret)
		ret = -errno;
	return ret;
}

int main(int argc, char **argv)
{
	const char *destination = DEFAULT_IDENTITY_PATH;
	unsigned char serial[AIROHA_XPON_SERIAL_LEN];
	unsigned char password[AIROHA_XPON_PASSWORD_LEN];
	unsigned char operator_id[OMCI_CTC_OPERATOR_LENGTH] = { 0 };
	unsigned char loid[OMCI_CTC_LOID_LENGTH] = { 0 };
	unsigned char ctc_password[OMCI_CTC_PASSWORD_LENGTH] = { 0 };
	char input[128];
	int ctc_enabled = 0;
	int ret;

	if (argc >= 2 && !strcmp(argv[1], "--ctc-loid")) {
		ctc_enabled = 1;
		if (argc == 3)
			destination = argv[2];
		else if (argc != 2)
			goto usage;
	} else if (argc == 2) {
		destination = argv[1];
	} else if (argc != 1) {
usage:
		fprintf(stderr,
			"Dùng: %s [--ctc-loid] [file-identity]\n", argv[0]);
		return 2;
	}
	if (geteuid() != 0) {
		fprintf(stderr, "xpon-provision phải chạy bằng root\n");
		return 1;
	}
	fprintf(stderr,
		"Nhập SN GPON dạng canonical: 4 ký tự vendor + 8 chữ số hex "
		"(ví dụ ZTEG12345678), hoặc hex: + 16 chữ số hex raw.\n");
	ret = read_line("SN: ", input, sizeof(input), 0);
	if (!ret)
		ret = parse_gpon_serial(input, serial);
	clear(input, sizeof(input));
	if (ret) {
		fprintf(stderr, "SN không hợp lệ\n");
		goto out;
	}
	fprintf(stderr,
		"Nhập PLOAM password 1..10 ký tự ASCII hợp lệ; giá trị ngắn "
		"được NUL-pad. Dùng hex: + 20 chữ số hex cho raw 10 byte.\n");
	ret = read_line("PLOAM password: ", input, sizeof(input), 1);
	if (!ret)
		ret = parse_ploam_password(input, password, sizeof(password));
	clear(input, sizeof(input));
	if (ret) {
		fprintf(stderr, "PLOAM password không hợp lệ\n");
		goto out;
	}
	if (ctc_enabled) {
		fprintf(stderr,
			"CTC LOID là OMCI class 0xfffa, tách biệt PLOAM password.\n");
		ret = read_line("Operator ID (1..4 ký tự hoặc hex:8): ",
			input, sizeof(input), 0);
		if (!ret)
			ret = parse_padded_value(input, operator_id,
				sizeof(operator_id));
		clear(input, sizeof(input));
		if (!ret)
			ret = read_line("LOID (1..24 ký tự hoặc hex:48): ",
				input, sizeof(input), 1);
		if (!ret)
			ret = parse_padded_value(input, loid, sizeof(loid));
		clear(input, sizeof(input));
		if (!ret)
			ret = read_line(
				"CTC password (1..12 ký tự hoặc hex:24): ",
				input, sizeof(input), 1);
		if (!ret)
			ret = parse_padded_value(input, ctc_password,
				sizeof(ctc_password));
		clear(input, sizeof(input));
		if (ret) {
			fprintf(stderr, "CTC LOID identity không hợp lệ\n");
			goto out;
		}
	}
	ret = write_identity(destination, serial, password, ctc_enabled,
		operator_id, loid, ctc_password);
	if (ret)
		fprintf(stderr, "Không thể ghi %s: %s\n", destination, strerror(-ret));
	else
		fprintf(stderr, "Đã lưu identity root-only tại %s\n", destination);
out:
	clear(serial, sizeof(serial));
	clear(password, sizeof(password));
	clear(operator_id, sizeof(operator_id));
	clear(loid, sizeof(loid));
	clear(ctc_password, sizeof(ctc_password));
	return ret ? 1 : 0;
}
