#include <stdlib.h>
#include <stdio.h>
#include <unistd.h>
#include <string.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <netdb.h>
#include <arpa/inet.h>
#include "helpers.h"
#include "requests.h"

char *compute_get_request(char *host, char *url, char *query_params,
                          char **cookies, int cookies_count)
{
    int i;
    char *message = calloc(BUFLEN, sizeof(char));
    char *line = calloc(LINELEN, sizeof(char));
    if (query_params != NULL)
    {
        snprintf(line, LINELEN, "GET %s?%s HTTP/1.1", url, query_params);
    }
    else
    {
        snprintf(line, LINELEN, "GET %s HTTP/1.1", url);
    }
    compute_message(message, line);
    snprintf(line, LINELEN, "Host: %s", host);
    compute_message(message, line);
    snprintf(line, LINELEN, "User-Agent: Mozilla/5.0");
    compute_message(message, line);
    snprintf(line, LINELEN, "Connection: keep-alive");
    compute_message(message, line);
    if (cookies != NULL && cookies_count > 0)
    {
        strncpy(line, "Cookie: ", LINELEN - 1);
        line[LINELEN - 1] = '\0';

        for (i = 0; i < cookies_count; i++)
        {
            if (i > 0)
            {
                strncat(line, "; ", LINELEN - strlen(line) - 1);
            }
            strncat(line, cookies[i], LINELEN - strlen(line) - 1);
        }
        compute_message(message, line);
    }
    compute_message(message, "");
    free(line);
    return message;
}
char *compute_post_request(char *host, char *url, char *content_type, char **body_data,
                           int body_data_fields_count, char **cookies, int cookies_count)
{
    int i, len = 0;
    char *message = calloc(BUFLEN, sizeof(char));
    char *line = calloc(LINELEN, sizeof(char));
    char *body_data_buffer = calloc(LINELEN, sizeof(char));
    snprintf(line, LINELEN, "POST %s HTTP/1.1", url);
    compute_message(message, line);
    snprintf(line, LINELEN, "Host: %s", host);
    compute_message(message, line);
    snprintf(line, LINELEN, "Connection: keep-alive");
    compute_message(message, line);
    snprintf(line, LINELEN, "Content-Type: %s", content_type);
    compute_message(message, line);
    for (i = 0; i < body_data_fields_count; i++)
    {
        len += strlen(body_data[i]);
        if (i < body_data_fields_count - 1)
        {
            len += 1;
        }
    }
    snprintf(line, LINELEN, "Content-Length: %d", len);
    compute_message(message, line);
    if (cookies != NULL && cookies_count > 0)
    {
        strncpy(line, "Cookie: ", LINELEN - 1);
        line[LINELEN - 1] = '\0';

        for (i = 0; i < cookies_count; i++)
        {
            if (i > 0)
            {
                strncat(line, "; ", LINELEN - strlen(line) - 1);
            }
            strncat(line, cookies[i], LINELEN - strlen(line) - 1);
        }
        compute_message(message, line);
    }
    compute_message(message, "");
    body_data_buffer[0] = '\0';
    for (i = 0; i < body_data_fields_count; i++)
    {
        if (i > 0)
        {
            strncat(body_data_buffer, "&", LINELEN - strlen(body_data_buffer) - 1);
        }
        strncat(body_data_buffer, body_data[i], LINELEN - strlen(body_data_buffer) - 1);
    }
    compute_message(message, body_data_buffer);

    free(line);
    free(body_data_buffer);
    return message;
}
