#include <stdlib.h>
#include <stdio.h>
#include <unistd.h>
#include <string.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include "helpers.h"
#include "buffer.h"
#include "requests.h"
#include <ctype.h>
#include "parson.h"

#define SERVER_HOST "63.32.125.183"
#define SERVER_PORT 8081

#define MAX_CRED_LEN 128
#define MAX_USER_LEN 128
#define MAX_ID_LEN 256
#define PAYLOAD_LEN 64
#define MAX_TOKEN_LEN 512
#define MAX_TITLE_LEN 512
#define MOVIES_PAYLOAD_LEN 64
#define MAX_COOKIE_LEN 512
#define MAX_YEAR_LEN 16
#define MAX_DESC_LEN 1024
#define MAX_RATING_LEN 16
#define MAX_STR_LEN 512
#define MAX_NUM_LEN 16
#define MAX_PAYLOAD_LEN 1024
#define LOGIN_ADMIN_ENDPOINT "/api/v1/tema/admin/login"
#define ADD_USER_ENDPOINT "/api/v1/tema/admin/users"
#define GET_USERS_ENDPOINT "/api/v1/tema/admin/users"
#define DELETE_USER_ENDPOINT "/api/v1/tema/admin/users"
#define LOGIN_USER_ENDPOINT "/api/v1/tema/user/login"

#define ACCESS_ENDPOINT "/api/v1/tema/library/access"
#define MOVIES_LIST_ENDPOINT "/api/v1/tema/library/movies"
#define MOVIE_ID_ENDPOINT_FMT "/api/v1/tema/library/movies/%s"
#define ADD_MOVIE_ENDPOINT "/api/v1/tema/library/movies"
#define GET_COLLECTIONS_ENDPOINT "/api/v1/tema/library/collections"
#define GET_COLLECTION_ENDPOINT_FMT "/api/v1/tema/library/collections/%s"
#define ADD_COLLECTION_ENDPOINT "/api/v1/tema/library/collections"
#define DELETE_COLLECTION_ENDPOINT_FMT "/api/v1/tema/library/collections/%s"
#define ADD_MOVIE_TO_COLLECTION_FMT "/api/v1/tema/library/collections/%s/movies"
#define DELETE_MOVIE_FROM_COLLECTION_FMT "/api/v1/tema/library/collections/%s/movies/%s"

#define BUFLEN 6000

int main(void)
{
    char command[BUFLEN];
    char session_cookie[BUFLEN] = {0};
    char jwt_token[BUFLEN] = {0};
    int admin_logged_in = 0;
    int user_logged_in = 0;

    while (1)
    {
        fgets(command, sizeof command, stdin);
        command[strcspn(command, "\n")] = 0;
        if (strcmp(command, "exit") == 0)
            break;
        if (strcmp(command, "login_admin") == 0)
        {
            if (admin_logged_in)
            {
                printf("ERROR: Admin already logged in\n");
                continue;
            }

            char user_buf[MAX_CRED_LEN + 1], pass_buf[MAX_CRED_LEN + 1];
            printf("username=");
            fflush(stdout);
            if (!fgets(user_buf, sizeof user_buf, stdin))
            {
                printf("ERROR: Failed to read username\n");
                continue;
            }
            printf("password=");
            fflush(stdout);
            if (!fgets(pass_buf, sizeof pass_buf, stdin))
            {
                printf("ERROR: Failed to read password\n");
                continue;
            }
            user_buf[strcspn(user_buf, "\n")] = '\0';
            pass_buf[strcspn(pass_buf, "\n")] = '\0';

            JSON_Value *req_val = json_value_init_object();
            JSON_Object *req_obj = json_value_get_object(req_val);
            json_object_set_string(req_obj, "username", user_buf);
            json_object_set_string(req_obj, "password", pass_buf);
            char *req_payload = json_serialize_to_string(req_val);
            size_t req_len = strlen(req_payload);

            char request[BUFLEN];
            int rn = snprintf(request, sizeof request,
                              "POST %s HTTP/1.1\r\n"
                              "Host: %s:%d\r\n"
                              "Content-Type: application/json\r\n"
                              "Content-Length: %zu\r\n"
                              "Connection: close\r\n"
                              "\r\n"
                              "%s",
                              LOGIN_ADMIN_ENDPOINT,
                              SERVER_HOST, SERVER_PORT,
                              req_len,
                              req_payload);
            if (rn < 0 || (size_t)rn >= sizeof request)
            {
                printf("ERROR: Request too long\n");
                json_free_serialized_string(req_payload);
                json_value_free(req_val);
                continue;
            }

            int sockfd = open_connection(SERVER_HOST, SERVER_PORT, AF_INET, SOCK_STREAM, 0);
            send_to_server(sockfd, request);
            char *raw = receive_from_server(sockfd);

            char *hdr_end = strstr(raw, "\r\n\r\n");
            char *body = hdr_end ? hdr_end + 4 : raw;
            JSON_Value *res_val = json_parse_string(body);
            JSON_Object *res_obj = res_val ? json_value_get_object(res_val) : NULL;

            char *set_cookie = strstr(raw, "Set-Cookie: ");
            if (res_obj && !json_object_has_value_of_type(res_obj, "error", JSONString) && set_cookie)
            {
                set_cookie += strlen("Set-Cookie: ");
                char *end = strchr(set_cookie, ';');
                size_t len = end ? (size_t)(end - set_cookie) : strlen(set_cookie);
                if (len > MAX_COOKIE_LEN)
                    len = MAX_COOKIE_LEN;
                strncpy(session_cookie, set_cookie, len);
                session_cookie[len] = '\0';

                printf("SUCCESS: Admin authenticated successfully\n");
                admin_logged_in = 1;
            }
            else
            {
                const char *err = res_obj && json_object_get_string(res_obj, "error")
                                      ? json_object_get_string(res_obj, "error")
                                      : "login_admin failed";
                printf("ERROR: %s\n", err);
            }

            free(raw);
            close_connection(sockfd);
            json_free_serialized_string(req_payload);
            json_value_free(req_val);
            if (res_val)
                json_value_free(res_val);
            continue;
        }

        if (strcmp(command, "add_user") == 0)
        {
            if (!admin_logged_in)
            {
                printf("ERROR: Admin not logged in\n");
                continue;
            }

            char user_buf[BUFLEN], pass_buf[BUFLEN];
            printf("username=");
            fflush(stdout);
            if (!fgets(user_buf, sizeof user_buf, stdin))
            {
                printf("ERROR: Failed to read username\n");
                continue;
            }
            user_buf[strcspn(user_buf, "\n")] = '\0';
            if (strchr(user_buf, ' '))
            {
                printf("ERROR: Invalid username\n");
                continue;
            }

            printf("password=");
            fflush(stdout);
            if (!fgets(pass_buf, sizeof pass_buf, stdin))
            {
                printf("ERROR: Failed to read password\n");
                continue;
            }
            pass_buf[strcspn(pass_buf, "\n")] = '\0';

            char username[MAX_USER_LEN + 1], password[MAX_USER_LEN + 1];
            strncpy(username, user_buf, MAX_USER_LEN);
            username[MAX_USER_LEN] = '\0';
            strncpy(password, pass_buf, MAX_USER_LEN);
            password[MAX_USER_LEN] = '\0';

            JSON_Value *val = json_value_init_object();
            JSON_Object *obj = json_value_get_object(val);
            json_object_set_string(obj, "username", username);
            json_object_set_string(obj, "password", password);
            char *payload = json_serialize_to_string(val);

            char cookie[MAX_COOKIE_LEN + 1];
            strncpy(cookie, session_cookie, MAX_COOKIE_LEN);
            cookie[MAX_COOKIE_LEN] = '\0';

            char request[BUFLEN];
            int rn = snprintf(request, sizeof request,
                              "POST %s HTTP/1.1\r\n"
                              "Host: %s:%d\r\n"
                              "Content-Type: application/json\r\n"
                              "Content-Length: %zu\r\n"
                              "Cookie: %s\r\n"
                              "Connection: close\r\n"
                              "\r\n"
                              "%s",
                              ADD_USER_ENDPOINT,
                              SERVER_HOST, SERVER_PORT,
                              strlen(payload),
                              cookie,
                              payload);
            if (rn < 0 || rn >= (int)sizeof request)
            {
                printf("ERROR: Request too long\n");
                json_free_serialized_string(payload);
                json_value_free(val);
                continue;
            }

            int sockfd = open_connection(SERVER_HOST, SERVER_PORT,
                                         AF_INET, SOCK_STREAM, 0);
            send_to_server(sockfd, request);
            char *response = receive_from_server(sockfd);

            char *body_json = basic_extract_json_response(response);
            if (body_json && !strstr(response, "\"404\"") && !strstr(response, "\"409\""))
            {
                printf("SUCCESS: User added successfully\n");
            }
            else
            {
                printf("ERROR: %s\n", body_json ? body_json : "add_user failed");
            }

            json_free_serialized_string(payload);
            json_value_free(val);
            free(response);
            close_connection(sockfd);
            continue;
        }

        if (strcmp(command, "get_users") == 0)
        {
            if (!admin_logged_in)
            {
                printf("ERROR: Admin not logged in\n");
                continue;
            }

            char cookie[MAX_COOKIE_LEN + 1];
            strncpy(cookie, session_cookie, MAX_COOKIE_LEN);
            cookie[MAX_COOKIE_LEN] = '\0';

            char request[BUFLEN];
            int rn = snprintf(request, sizeof request,
                              "GET %s HTTP/1.1\r\n"
                              "Host: %s:%d\r\n"
                              "Cookie: %s\r\n"
                              "Connection: close\r\n"
                              "\r\n",
                              GET_USERS_ENDPOINT,
                              SERVER_HOST, SERVER_PORT,
                              cookie);
            if (rn < 0 || rn >= (int)sizeof request)
            {
                printf("ERROR: Request too long\n");
                continue;
            }

            int sockfd = open_connection(SERVER_HOST, SERVER_PORT,
                                         AF_INET, SOCK_STREAM, 0);
            send_to_server(sockfd, request);
            char *response = receive_from_server(sockfd);
            char *body = basic_extract_json_response(response);

            if (body && !strstr(response, "\"error\""))
            {
                JSON_Value *root_val = json_parse_string(body);
                JSON_Object *root_obj = json_value_get_object(root_val);
                if (!root_obj)
                {
                    printf("ERROR: Invalid JSON response\n");
                }
                else
                {
                    JSON_Array *users = json_object_get_array(root_obj, "users");
                    if (!users)
                    {
                        printf("ERROR: Invalid JSON response\n");
                    }
                    else
                    {
                        size_t count = json_array_get_count(users);
                        printf("SUCCESS: Lista utilizatorilor\n");
                        for (size_t i = 0; i < count; ++i)
                        {
                            JSON_Object *obj = json_array_get_object(users, i);
                            int id = (int)json_object_get_number(obj, "id");
                            const char *username = json_object_get_string(obj, "username");
                            const char *password = json_object_get_string(obj, "password");
                            printf("#%d %s:%s\n", id, username, password);
                        }
                    }
                }
                json_value_free(root_val);
            }
            else
            {
                printf("ERROR: %s\n", body ? body : "get_users failed");
            }

            free(response);
            close_connection(sockfd);
            continue;
        }

        if (strcmp(command, "delete_user") == 0)
        {
            if (!admin_logged_in)
            {
                printf("ERROR: Admin not logged in\n");
                continue;
            }

            char user_buf[BUFLEN];
            printf("username=");
            fflush(stdout);
            if (!fgets(user_buf, sizeof user_buf, stdin))
            {
                printf("ERROR: Failed to read username\n");
                continue;
            }
            user_buf[strcspn(user_buf, "\n")] = '\0';

            char username[MAX_USER_LEN + 1];
            strncpy(username, user_buf, MAX_USER_LEN);
            username[MAX_USER_LEN] = '\0';

            char cookie[MAX_COOKIE_LEN + 1];
            strncpy(cookie, session_cookie, MAX_COOKIE_LEN);
            cookie[MAX_COOKIE_LEN] = '\0';

            char request[BUFLEN];
            int rn = snprintf(request, sizeof request,
                              "DELETE %s/%s HTTP/1.1\r\n"
                              "Host: %s:%d\r\n"
                              "Cookie: %s\r\n"
                              "Connection: close\r\n"
                              "\r\n",
                              DELETE_USER_ENDPOINT, username,
                              SERVER_HOST, SERVER_PORT,
                              cookie);
            if (rn < 0 || rn >= (int)sizeof request)
            {
                printf("ERROR: Request too long\n");
                continue;
            }

            int sockfd = open_connection(SERVER_HOST, SERVER_PORT,
                                         AF_INET, SOCK_STREAM, 0);
            send_to_server(sockfd, request);
            char *response = receive_from_server(sockfd);

            char *body_json = basic_extract_json_response(response);
            if (body_json && !strstr(response, "\"error\""))
            {
                printf("SUCCESS: Utilizator șters\n");
            }
            else
            {
                printf("ERROR: %s\n",
                       body_json ? body_json : "delete_user failed");
            }

            free(response);
            close_connection(sockfd);
            continue;
        }
        if (strcmp(command, "login") == 0)
        {
            char admin_buf[BUFLEN], user_buf[BUFLEN], pass_buf[BUFLEN];
            printf("admin_username=");
            fflush(stdout);
            if (!fgets(admin_buf, sizeof admin_buf, stdin))
            {
                printf("ERROR: Failed to read admin_username\n");
                continue;
            }
            printf("username=");
            fflush(stdout);
            if (!fgets(user_buf, sizeof user_buf, stdin))
            {
                printf("ERROR: Failed to read username\n");
                continue;
            }
            printf("password=");
            fflush(stdout);
            if (!fgets(pass_buf, sizeof pass_buf, stdin))
            {
                printf("ERROR: Failed to read password\n");
                continue;
            }
            admin_buf[strcspn(admin_buf, "\n")] = '\0';
            user_buf[strcspn(user_buf, "\n")] = '\0';
            pass_buf[strcspn(pass_buf, "\n")] = '\0';

            char admin_username[MAX_STR_LEN + 1], username[MAX_STR_LEN + 1], password[MAX_STR_LEN + 1];
            strncpy(admin_username, admin_buf, MAX_STR_LEN);
            admin_username[MAX_STR_LEN] = '\0';
            strncpy(username, user_buf, MAX_STR_LEN);
            username[MAX_STR_LEN] = '\0';
            strncpy(password, pass_buf, MAX_STR_LEN);
            password[MAX_STR_LEN] = '\0';

            JSON_Value *val = json_value_init_object();
            JSON_Object *obj = json_value_get_object(val);
            json_object_set_string(obj, "admin_username", admin_username);
            json_object_set_string(obj, "username", username);
            json_object_set_string(obj, "password", password);
            char *payload = json_serialize_to_string(val);

            char request[BUFLEN];
            int rn = snprintf(request, sizeof request,
                              "POST %s HTTP/1.1\r\n"
                              "Host: %s:%d\r\n"
                              "Content-Type: application/json\r\n"
                              "Content-Length: %zu\r\n"
                              "Connection: close\r\n"
                              "\r\n"
                              "%s",
                              LOGIN_USER_ENDPOINT,
                              SERVER_HOST, SERVER_PORT,
                              strlen(payload),
                              payload);
            if (rn < 0 || rn >= (int)sizeof request)
            {
                printf("ERROR: Request too long\n");
                json_free_serialized_string(payload);
                json_value_free(val);
                continue;
            }

            int sockfd = open_connection(SERVER_HOST, SERVER_PORT, AF_INET, SOCK_STREAM, 0);
            send_to_server(sockfd, request);
            char *response = receive_from_server(sockfd);

            char *set_cookie = strstr(response, "Set-Cookie: ");
            char *body_json = basic_extract_json_response(response);
            if (set_cookie && body_json && !strstr(response, "\"error\""))
            {
                set_cookie += strlen("Set-Cookie: ");
                char *end = strchr(set_cookie, ';');
                size_t len = end ? (size_t)(end - set_cookie) : strlen(set_cookie);
                if (len >= BUFLEN)
                    len = BUFLEN - 1;
                strncpy(session_cookie, set_cookie, len);
                session_cookie[len] = '\0';

                printf("SUCCESS: Autentificare reușită\n");
                user_logged_in = 1;
            }
            else
            {
                printf("ERROR: %s\n", body_json ? body_json : "login failed");
            }

            json_free_serialized_string(payload);
            json_value_free(val);
            free(response);
            close_connection(sockfd);
            continue;
        }
        if (strcmp(command, "get_access") == 0)
        {
            if (!user_logged_in)
            {
                printf("ERROR: User not logged in\n");
                continue;
            }

            char cookie[MAX_COOKIE_LEN + 1];
            strncpy(cookie, session_cookie, MAX_COOKIE_LEN);
            cookie[MAX_COOKIE_LEN] = '\0';

            char request[BUFLEN];
            int rn = snprintf(request, sizeof request,
                              "GET %s HTTP/1.1\r\n"
                              "Host: %s:%d\r\n"
                              "Cookie: %s\r\n"
                              "Connection: close\r\n"
                              "\r\n",
                              ACCESS_ENDPOINT,
                              SERVER_HOST, SERVER_PORT,
                              cookie);
            if (rn < 0 || rn >= (int)sizeof request)
            {
                printf("ERROR: Request too long\n");
                continue;
            }

            int sockfd = open_connection(SERVER_HOST, SERVER_PORT, AF_INET, SOCK_STREAM, 0);
            send_to_server(sockfd, request);
            char *response = receive_from_server(sockfd);
            char *body = basic_extract_json_response(response);

            if (body && !strstr(response, "\"error\""))
            {
                JSON_Value *root_val = json_parse_string(body);
                JSON_Object *root_obj = json_value_get_object(root_val);
                const char *token = json_object_get_string(root_obj, "token");
                if (token)
                {
                    strncpy(jwt_token, token, MAX_TOKEN_LEN - 1);
                    jwt_token[MAX_TOKEN_LEN - 1] = '\0';
                    printf("SUCCESS: Token JWT primit\n");
                }
                else
                {
                    printf("ERROR: access failed (no token)\n");
                }
                json_value_free(root_val);
            }
            else
            {
                printf("ERROR: %s\n", body ? body : "get_access failed");
            }

            free(response);
            close_connection(sockfd);
            continue;
        }
        if (strcmp(command, "get_movies") == 0)
        {
            if (!jwt_token[0])
            {
                printf("ERROR: No JWT token, run get_access first\n");
                continue;
            }

            char token[MAX_TOKEN_LEN + 1];
            strncpy(token, jwt_token, MAX_TOKEN_LEN);
            token[MAX_TOKEN_LEN] = '\0';

            char request[BUFLEN];
            int rn = snprintf(request, sizeof request,
                              "GET %s HTTP/1.1\r\n"
                              "Host: %s:%d\r\n"
                              "Authorization: Bearer %s\r\n"
                              "Connection: close\r\n"
                              "\r\n",
                              MOVIES_LIST_ENDPOINT,
                              SERVER_HOST, SERVER_PORT,
                              token);
            if (rn < 0 || rn >= (int)sizeof request)
            {
                printf("ERROR: Request too long\n");
                continue;
            }

            int sockfd = open_connection(SERVER_HOST, SERVER_PORT, AF_INET, SOCK_STREAM, 0);
            send_to_server(sockfd, request);
            char *response = receive_from_server(sockfd);
            char *body = basic_extract_json_response(response);

            if (body && !strstr(response, "\"error\""))
            {
                JSON_Value *root_val = json_parse_string(body);
                JSON_Object *root_obj = json_value_get_object(root_val);
                JSON_Array *movies = json_object_get_array(root_obj, "movies");
                if (!movies)
                {
                    printf("ERROR: Invalid JSON response\n");
                }
                else
                {
                    size_t count = json_array_get_count(movies);
                    printf("SUCCESS: Lista filmelor\n");
                    for (size_t i = 0; i < count; ++i)
                    {
                        JSON_Object *obj = json_array_get_object(movies, i);
                        int id = (int)json_object_get_number(obj, "id");
                        const char *title = json_object_get_string(obj, "title");
                        printf("#%d %s\n", id, title);
                    }
                }
                json_value_free(root_val);
            }
            else
            {
                printf("ERROR: %s\n", body ? body : "get_movies failed");
            }

            free(response);
            close_connection(sockfd);
            continue;
        }

        if (strcmp(command, "get_movie") == 0)
        {
            if (!jwt_token[0])
            {
                printf("ERROR: No JWT token, run get_access first\n");
                continue;
            }
            char id_buf[BUFLEN];
            printf("id=");
            fflush(stdout);
            if (!fgets(id_buf, sizeof id_buf, stdin))
            {
                printf("ERROR: Failed to read id\n");
                continue;
            }
            id_buf[strcspn(id_buf, "\n")] = '\0';
            char movie_id[MAX_ID_LEN + 1], token[MAX_TOKEN_LEN + 1];
            strncpy(movie_id, id_buf, MAX_ID_LEN);
            movie_id[MAX_ID_LEN] = '\0';
            strncpy(token, jwt_token, MAX_TOKEN_LEN);
            token[MAX_TOKEN_LEN] = '\0';
            char endpoint[BUFLEN];
            int en = snprintf(endpoint, sizeof endpoint, MOVIE_ID_ENDPOINT_FMT, movie_id);
            if (en < 0 || en >= (int)sizeof endpoint)
            {
                printf("ERROR: Endpoint too long\n");
                continue;
            }
            char request[BUFLEN];
            int rn = snprintf(request, sizeof request,
                              "GET %s HTTP/1.1\r\n"
                              "Host: %s:%d\r\n"
                              "Authorization: Bearer %s\r\n"
                              "Connection: close\r\n"
                              "\r\n",
                              endpoint,
                              SERVER_HOST, SERVER_PORT,
                              token);
            if (rn < 0 || rn >= (int)sizeof request)
            {
                printf("ERROR: Request too long\n");
                continue;
            }
            int sockfd = open_connection(SERVER_HOST, SERVER_PORT, AF_INET, SOCK_STREAM, 0);
            send_to_server(sockfd, request);
            char *response = receive_from_server(sockfd);
            char *body = basic_extract_json_response(response);
            if (body && !strstr(response, "\"error\""))
            {
                JSON_Value *root_val = json_parse_string(body);
                JSON_Object *obj = json_value_get_object(root_val);
                printf("SUCCESS: Detalii film\n");
                const char *title = json_object_get_string(obj, "title");
                if (title)
                    printf("title: %s\n", title);
                int year = (int)json_object_get_number(obj, "year");
                printf("year: %d\n", year);
                const char *desc = json_object_get_string(obj, "description");
                if (desc)
                    printf("description: %s\n", desc);
                const char *rating = json_object_get_string(obj, "rating");
                if (rating)
                    printf("rating: %s\n", rating);
                json_value_free(root_val);
            }
            else
            {
                printf("ERROR: %s\n", body ? body : "get_movie failed");
            }
            free(response);
            close_connection(sockfd);
            continue;
        }

        if (strcmp(command, "add_movie") == 0)
        {
            if (!jwt_token[0])
            {
                printf("ERROR: No JWT token, run get_access first\n");
                continue;
            }
            char title_buf[BUFLEN], year_buf[BUFLEN], desc_buf[BUFLEN], rating_buf[BUFLEN];
            printf("title=");
            fflush(stdout);
            if (!fgets(title_buf, sizeof title_buf, stdin))
            {
                printf("ERROR: Failed to read title\n");
                continue;
            }
            printf("year=");
            fflush(stdout);
            if (!fgets(year_buf, sizeof year_buf, stdin))
            {
                printf("ERROR: Failed to read year\n");
                continue;
            }
            printf("description=");
            fflush(stdout);
            if (!fgets(desc_buf, sizeof desc_buf, stdin))
            {
                printf("ERROR: Failed to read description\n");
                continue;
            }
            printf("rating=");
            fflush(stdout);
            if (!fgets(rating_buf, sizeof rating_buf, stdin))
            {
                printf("ERROR: Failed to read rating\n");
                continue;
            }
            title_buf[strcspn(title_buf, "\n")] = '\0';
            year_buf[strcspn(year_buf, "\n")] = '\0';
            desc_buf[strcspn(desc_buf, "\n")] = '\0';
            rating_buf[strcspn(rating_buf, "\n")] = '\0';
            char token[MAX_TOKEN_LEN + 1];
            strncpy(token, jwt_token, MAX_TOKEN_LEN);
            token[MAX_TOKEN_LEN] = '\0';
            JSON_Value *root_val = json_value_init_object();
            JSON_Object *root_obj = json_value_get_object(root_val);
            json_object_set_string(root_obj, "title", title_buf);
            json_object_set_number(root_obj, "year", atoi(year_buf));
            json_object_set_string(root_obj, "description", desc_buf);
            json_object_set_number(root_obj, "rating", atof(rating_buf));
            char *payload = json_serialize_to_string(root_val);
            char request[BUFLEN];
            int rn = snprintf(request, sizeof request,
                              "POST %s HTTP/1.1\r\n"
                              "Host: %s:%d\r\n"
                              "Content-Type: application/json\r\n"
                              "Content-Length: %zu\r\n"
                              "Authorization: Bearer %s\r\n"
                              "Connection: close\r\n"
                              "\r\n"
                              "%s",
                              ADD_MOVIE_ENDPOINT,
                              SERVER_HOST, SERVER_PORT,
                              strlen(payload),
                              token,
                              payload);
            if (rn < 0 || rn >= (int)sizeof request)
            {
                printf("ERROR: Request too long\n");
                json_free_serialized_string(payload);
                json_value_free(root_val);
                continue;
            }
            int sockfd = open_connection(SERVER_HOST, SERVER_PORT, AF_INET, SOCK_STREAM, 0);
            send_to_server(sockfd, request);
            char *response = receive_from_server(sockfd);
            char *body = basic_extract_json_response(response);
            if (body && !strstr(response, "\"error\""))
            {
                printf("SUCCESS: Movie added successfully\n");
            }
            else
            {
                printf("ERROR: %s\n", body ? body : "add_movie failed");
            }
            json_free_serialized_string(payload);
            json_value_free(root_val);
            free(response);
            close_connection(sockfd);
            continue;
        }

        if (strcmp(command, "delete_movie") == 0)
        {
            if (!jwt_token[0])
            {
                printf("ERROR: No JWT token, run get_access first\n");
                continue;
            }
            char id_buf[BUFLEN];
            printf("id=");
            fflush(stdout);
            if (!fgets(id_buf, sizeof id_buf, stdin))
            {
                printf("ERROR: Failed to read id\n");
                continue;
            }
            id_buf[strcspn(id_buf, "\n")] = '\0';
            char movie_id[MAX_ID_LEN + 1];
            strncpy(movie_id, id_buf, MAX_ID_LEN);
            movie_id[MAX_ID_LEN] = '\0';
            char endpoint[BUFLEN];
            int en = snprintf(endpoint, sizeof endpoint,
                              MOVIE_ID_ENDPOINT_FMT,
                              movie_id);
            if (en < 0 || en >= (int)sizeof endpoint)
            {
                printf("ERROR: Endpoint too long\n");
                continue;
            }
            char request[BUFLEN];
            int rn = snprintf(request, sizeof request,
                              "DELETE %s HTTP/1.1\r\n"
                              "Host: %s:%d\r\n"
                              "Authorization: Bearer %s\r\n"
                              "Connection: close\r\n"
                              "\r\n",
                              endpoint,
                              SERVER_HOST, SERVER_PORT,
                              jwt_token);
            if (rn < 0 || rn >= (int)sizeof request)
            {
                printf("ERROR: Request too long\n");
                continue;
            }
            int sockfd = open_connection(SERVER_HOST, SERVER_PORT,
                                         AF_INET, SOCK_STREAM, 0);
            send_to_server(sockfd, request);
            char *response = receive_from_server(sockfd);
            char *body_json = basic_extract_json_response(response);
            if (body_json && !strstr(response, "\"error\""))
            {
                printf("SUCCESS: Film șters cu succes\n");
            }
            else
            {
                printf("ERROR: %s\n",
                       body_json ? body_json : "delete_movie failed");
            }

            free(response);
            close_connection(sockfd);
            continue;
        }
        if (strcmp(command, "update_movie") == 0)
        {
            if (!jwt_token[0])
            {
                printf("ERROR: No JWT token, run get_access first\n");
                continue;
            }
            char id_buf[MAX_ID_LEN + 1], title[MAX_TITLE_LEN + 1], year_buf[MAX_YEAR_LEN + 1],
                desc[MAX_DESC_LEN + 1], rating_buf[MAX_RATING_LEN + 1];
            printf("id=");
            fflush(stdout);
            if (!fgets(id_buf, sizeof id_buf, stdin))
            {
                printf("ERROR: Failed to read id\n");
                continue;
            }
            printf("title=");
            fflush(stdout);
            if (!fgets(title, sizeof title, stdin))
            {
                printf("ERROR: Failed to read title\n");
                continue;
            }
            printf("year=");
            fflush(stdout);
            if (!fgets(year_buf, sizeof year_buf, stdin))
            {
                printf("ERROR: Failed to read year\n");
                continue;
            }
            printf("description=");
            fflush(stdout);
            if (!fgets(desc, sizeof desc, stdin))
            {
                printf("ERROR: Failed to read description\n");
                continue;
            }
            printf("rating=");
            fflush(stdout);
            if (!fgets(rating_buf, sizeof rating_buf, stdin))
            {
                printf("ERROR: Failed to read rating\n");
                continue;
            }
            id_buf[strcspn(id_buf, "\n")] = '\0';
            title[strcspn(title, "\n")] = '\0';
            year_buf[strcspn(year_buf, "\n")] = '\0';
            desc[strcspn(desc, "\n")] = '\0';
            rating_buf[strcspn(rating_buf, "\n")] = '\0';
            JSON_Value *root = json_value_init_object();
            JSON_Object *obj = json_value_get_object(root);
            json_object_set_string(obj, "title", title);
            json_object_set_number(obj, "year", atoi(year_buf));
            json_object_set_string(obj, "description", desc);
            json_object_set_number(obj, "rating", atof(rating_buf));
            char *payload = json_serialize_to_string(root);
            size_t payload_len = strlen(payload);
            char endpoint[BUFLEN];
            int en = snprintf(endpoint, sizeof endpoint, MOVIE_ID_ENDPOINT_FMT, id_buf);
            if (en < 0 || (size_t)en >= sizeof endpoint)
            {
                json_free_serialized_string(payload);
                json_value_free(root);
                printf("ERROR: Endpoint too long\n");
                continue;
            }
            char header[BUFLEN];
            int hn = snprintf(header, sizeof header,
                              "PUT %s HTTP/1.1\r\n"
                              "Host: %s:%d\r\n"
                              "Content-Type: application/json\r\n"
                              "Content-Length: %zu\r\n"
                              "Authorization: Bearer %s\r\n"
                              "Connection: close\r\n"
                              "\r\n",
                              endpoint, SERVER_HOST, SERVER_PORT, payload_len, jwt_token);
            if (hn < 0 || (size_t)hn >= sizeof header)
            {
                json_free_serialized_string(payload);
                json_value_free(root);
                printf("ERROR: Header too long\n");
                continue;
            }
            int sockfd = open_connection(SERVER_HOST, SERVER_PORT, AF_INET, SOCK_STREAM, 0);
            send_to_server(sockfd, header);
            send_to_server(sockfd, payload);
            char *response = receive_from_server(sockfd);
            char *body_json = basic_extract_json_response(response);
            if (body_json && !strstr(body_json, "\"error\""))
                printf("SUCCESS: Film actualizat\n");
            else
                printf("ERROR: %s\n", body_json ? body_json : "update_movie failed");
            free(response);
            close_connection(sockfd);
            json_free_serialized_string(payload);
            json_value_free(root);
            continue;
        }

        if (strcmp(command, "logout_admin") == 0)
        {
            if (!admin_logged_in)
            {
                printf("ERROR: Admin not logged in\n");
            }
            else
            {
                char cookie[MAX_COOKIE_LEN + 1];
                strncpy(cookie, session_cookie, MAX_COOKIE_LEN);
                cookie[MAX_COOKIE_LEN] = '\0';
                char request[BUFLEN];
                int rn = snprintf(request, sizeof request,
                                  "GET %s HTTP/1.1\r\n"
                                  "Host: %s:%d\r\n"
                                  "Cookie: %s\r\n"
                                  "Connection: close\r\n"
                                  "\r\n",
                                  "/api/v1/tema/admin/logout",
                                  SERVER_HOST, SERVER_PORT,
                                  cookie);
                if (rn < 0 || (size_t)rn >= sizeof request)
                {
                    printf("ERROR: Request too long\n");
                    continue;
                }
                int sockfd = open_connection(SERVER_HOST, SERVER_PORT, AF_INET, SOCK_STREAM, 0);
                send_to_server(sockfd, request);
                char *response = receive_from_server(sockfd);
                char *body_json = basic_extract_json_response(response);
                if (body_json && !strstr(body_json, "\"error\""))
                    printf("SUCCESS: Admin logged out\n");
                else
                    printf("ERROR: %s\n", body_json ? body_json : "logout_admin failed");
                free(response);
                close_connection(sockfd);
                admin_logged_in = 0;
                memset(session_cookie, 0, sizeof session_cookie);
            }
            continue;
        }

        if (strcmp(command, "logout") == 0)
        {
            if (!user_logged_in)
            {
                printf("ERROR: User not logged in\n");
            }
            else
            {
                char cookie[MAX_COOKIE_LEN + 1];
                strncpy(cookie, session_cookie, MAX_COOKIE_LEN);
                cookie[MAX_COOKIE_LEN] = '\0';
                char request[BUFLEN];
                int rn = snprintf(request, sizeof request,
                                  "GET %s HTTP/1.1\r\n"
                                  "Host: %s:%d\r\n"
                                  "Cookie: %s\r\n"
                                  "Connection: close\r\n"
                                  "\r\n",
                                  "/api/v1/tema/user/logout",
                                  SERVER_HOST, SERVER_PORT,
                                  cookie);
                if (rn < 0 || rn >= (int)sizeof request)
                {
                    printf("ERROR: Request too long\n");
                    continue;
                }
                int sockfd = open_connection(SERVER_HOST, SERVER_PORT,
                                             AF_INET, SOCK_STREAM, 0);
                send_to_server(sockfd, request);
                char *response = receive_from_server(sockfd);

                char *body_json = basic_extract_json_response(response);
                if (body_json && !strstr(response, "\"error\""))
                {
                    printf("SUCCESS: User logged out\n");
                    user_logged_in = 0;
                    memset(jwt_token, 0, BUFLEN);
                }
                else
                {
                    printf("ERROR: %s\n",
                           body_json ? body_json : "logout failed");
                }

                free(response);
                close_connection(sockfd);
            }
            continue;
        }
        if (strcmp(command, "add_collection") == 0)
        {
            if (!jwt_token[0])
            {
                printf("ERROR: No JWT token, run get_access first\n");
                continue;
            }
            char title_buf[MAX_TITLE_LEN + 1];
            printf("title=");
            fflush(stdout);
            if (!fgets(title_buf, sizeof title_buf, stdin))
            {
                printf("ERROR: Failed to read title\n");
                continue;
            }
            title_buf[strcspn(title_buf, "\n")] = '\0';
            char num_buf[MAX_NUM_LEN + 1];
            printf("num_movies=");
            fflush(stdout);
            if (!fgets(num_buf, sizeof num_buf, stdin))
            {
                printf("ERROR: Failed to read num_movies\n");
                continue;
            }
            int num_movies = atoi(num_buf);
            if (num_movies < 0)
                num_movies = 0;
            int movie_ids[num_movies];
            for (int i = 0; i < num_movies; i++)
            {
                char idx_buf[MAX_NUM_LEN + 1];
                printf("movie_id[%d]=", i);
                fflush(stdout);
                if (!fgets(idx_buf, sizeof idx_buf, stdin))
                {
                    num_movies = i;
                    break;
                }
                movie_ids[i] = atoi(idx_buf);
            }
            JSON_Value *req_val = json_value_init_object();
            JSON_Object *req_obj = json_value_get_object(req_val);
            json_object_set_string(req_obj, "title", title_buf);
            JSON_Value *arr_val = json_value_init_array();
            JSON_Array *arr = json_value_get_array(arr_val);
            json_object_set_value(req_obj, "movies", arr_val);
            for (int i = 0; i < num_movies; i++)
            {
                JSON_Value *mv_val = json_value_init_object();
                JSON_Object *mv_obj = json_value_get_object(mv_val);
                json_object_set_number(mv_obj, "id", movie_ids[i]);
                json_array_append_value(arr, mv_val);
            }
            char *payload = json_serialize_to_string(req_val);
            size_t payload_len = strlen(payload);
            char request[BUFLEN];
            int rn = snprintf(request, sizeof request,
                              "POST %s HTTP/1.1\r\n"
                              "Host: %s:%d\r\n"
                              "Content-Type: application/json\r\n"
                              "Content-Length: %zu\r\n"
                              "Authorization: Bearer %s\r\n"
                              "Connection: close\r\n"
                              "\r\n"
                              "%s",
                              ADD_COLLECTION_ENDPOINT,
                              SERVER_HOST, SERVER_PORT,
                              payload_len,
                              jwt_token,
                              payload);
            if (rn < 0 || (size_t)rn >= sizeof request)
            {
                printf("ERROR: Request too long\n");
                json_free_serialized_string(payload);
                json_value_free(req_val);
                continue;
            }
            int sockfd = open_connection(SERVER_HOST, SERVER_PORT, AF_INET, SOCK_STREAM, 0);
            send_to_server(sockfd, request);
            char *raw = receive_from_server(sockfd);
            char *body = strstr(raw, "\r\n\r\n");
            JSON_Value *res_val = json_parse_string(body ? body + 4 : raw);
            JSON_Object *res_obj = res_val ? json_value_get_object(res_val) : NULL;
            if (!res_obj || json_object_has_value_of_type(res_obj, "error", JSONString))
            {
                const char *err = res_obj && json_object_get_string(res_obj, "error")
                                      ? json_object_get_string(res_obj, "error")
                                      : "add_collection failed";
                printf("ERROR: %s\n", err);
                free(raw);
                close_connection(sockfd);
                json_free_serialized_string(payload);
                json_value_free(req_val);
                if (res_val)
                    json_value_free(res_val);
                continue;
            }
            char id_buf[MAX_ID_LEN + 1];
            snprintf(id_buf, sizeof id_buf, "%lld", (long long)json_object_get_number(res_obj, "id"));
            json_free_serialized_string(payload);
            json_value_free(req_val);
            if (res_val)
                json_value_free(res_val);
            free(raw);
            close_connection(sockfd);

            for (int i = 0; i < num_movies; i++)
            {
                JSON_Value *mv_req = json_value_init_object();
                JSON_Object *mv_req_obj = json_value_get_object(mv_req);
                json_object_set_number(mv_req_obj, "id", movie_ids[i]);
                char *mv_payload = json_serialize_to_string(mv_req);
                size_t mv_len = strlen(mv_payload);
                char endpoint[BUFLEN];
                int en = snprintf(endpoint, sizeof endpoint, ADD_MOVIE_TO_COLLECTION_FMT, id_buf);
                if (en < 0 || (size_t)en >= sizeof endpoint)
                {
                    printf("ERROR: Movie-endpoint too long\n");
                    json_free_serialized_string(mv_payload);
                    json_value_free(mv_req);
                    continue;
                }
                char req2[BUFLEN];
                int rn2 = snprintf(req2, sizeof req2,
                                   "POST %s HTTP/1.1\r\n"
                                   "Host: %s:%d\r\n"
                                   "Content-Type: application/json\r\n"
                                   "Content-Length: %zu\r\n"
                                   "Authorization: Bearer %s\r\n"
                                   "Connection: close\r\n"
                                   "\r\n"
                                   "%s",
                                   endpoint,
                                   SERVER_HOST, SERVER_PORT,
                                   mv_len,
                                   jwt_token,
                                   mv_payload);
                if (rn2 < 0 || (size_t)rn2 >= sizeof req2)
                {
                    printf("ERROR: Movie-add request too long for id %d\n", movie_ids[i]);
                    json_free_serialized_string(mv_payload);
                    json_value_free(mv_req);
                    continue;
                }
                int sock2 = open_connection(SERVER_HOST, SERVER_PORT, AF_INET, SOCK_STREAM, 0);
                send_to_server(sock2, req2);
                char *raw2 = receive_from_server(sock2);
                char *body2 = strstr(raw2, "\r\n\r\n");
                JSON_Value *res2 = json_parse_string(body2 ? body2 + 4 : raw2);
                JSON_Object *obj2 = res2 ? json_value_get_object(res2) : NULL;
                if (!obj2 || json_object_has_value_of_type(obj2, "error", JSONString))
                {
                    const char *err2 = obj2 && json_object_get_string(obj2, "error")
                                           ? json_object_get_string(obj2, "error")
                                           : "add_movie_to_collection failed";
                    printf("ERROR adding movie %d: %s\n", movie_ids[i], err2);
                }
                free(raw2);
                close_connection(sock2);
                json_free_serialized_string(mv_payload);
                json_value_free(mv_req);
                if (res2)
                    json_value_free(res2);
            }

            printf("SUCCESS: Colecție adăugată (id=%s)\n", id_buf);
            continue;
        }

        if (strcmp(command, "get_collections") == 0)
        {
            if (!jwt_token[0])
            {
                printf("ERROR: No JWT token, run get_access first\n");
                continue;
            }
            char request[BUFLEN];
            int rn = snprintf(request, sizeof request,
                              "GET %s HTTP/1.1\r\n"
                              "Host: %s:%d\r\n"
                              "Authorization: Bearer %s\r\n"
                              "Connection: close\r\n"
                              "\r\n",
                              GET_COLLECTIONS_ENDPOINT,
                              SERVER_HOST, SERVER_PORT,
                              jwt_token);
            if (rn < 0 || (size_t)rn >= sizeof request)
            {
                printf("ERROR: Request too long\n");
                continue;
            }
            int sockfd = open_connection(SERVER_HOST, SERVER_PORT, AF_INET, SOCK_STREAM, 0);
            send_to_server(sockfd, request);
            char *raw = receive_from_server(sockfd);
            char *body = strstr(raw, "\r\n\r\n");
            JSON_Value *res_val = json_parse_string(body ? body + 4 : raw);
            JSON_Object *res_obj = res_val ? json_value_get_object(res_val) : NULL;
            if (res_obj && !json_object_has_value_of_type(res_obj, "error", JSONString))
            {
                printf("SUCCESS: Lista colecțiilor\n");
                JSON_Array *arr = json_object_get_array(res_obj, "collections");
                size_t n = arr ? json_array_get_count(arr) : 0;
                for (size_t i = 0; i < n; i++)
                {
                    JSON_Object *col = json_array_get_object(arr, i);
                    long long id = (long long)json_object_get_number(col, "id");
                    const char *title = json_object_get_string(col, "title");
                    printf("#%lld: %s\n", id, title);
                }
            }
            else
            {
                const char *err = res_obj && json_object_get_string(res_obj, "error")
                                      ? json_object_get_string(res_obj, "error")
                                      : "get_collections failed";
                printf("ERROR: %s\n", err);
            }
            free(raw);
            close_connection(sockfd);
            if (res_val)
                json_value_free(res_val);
            continue;
        }

        if (strcmp(command, "get_collection") == 0)
        {
            if (!jwt_token[0])
            {
                printf("ERROR: No JWT token, run get_access first\n");
                continue;
            }
            char id_buf[MAX_ID_LEN + 1];
            printf("id=");
            fflush(stdout);
            if (!fgets(id_buf, sizeof id_buf, stdin))
            {
                printf("ERROR: Failed to read id\n");
                continue;
            }
            id_buf[strcspn(id_buf, "\n")] = '\0';
            char endpoint[BUFLEN];
            int en = snprintf(endpoint, sizeof endpoint, GET_COLLECTION_ENDPOINT_FMT, id_buf);
            if (en < 0 || (size_t)en >= sizeof endpoint)
            {
                printf("ERROR: Endpoint too long\n");
                continue;
            }
            char request[BUFLEN];
            int rn = snprintf(request, sizeof request,
                              "GET %s HTTP/1.1\r\n"
                              "Host: %s:%d\r\n"
                              "Authorization: Bearer %s\r\n"
                              "Connection: close\r\n"
                              "\r\n",
                              endpoint, SERVER_HOST, SERVER_PORT, jwt_token);
            if (rn < 0 || (size_t)rn >= sizeof request)
            {
                printf("ERROR: Request too long\n");
                continue;
            }
            int sock = open_connection(SERVER_HOST, SERVER_PORT, AF_INET, SOCK_STREAM, 0);
            send_to_server(sock, request);
            char *raw = receive_from_server(sock);
            char *body = strstr(raw, "\r\n\r\n");
            JSON_Value *res_val = json_parse_string(body ? body + 4 : raw);
            JSON_Object *res_obj = res_val ? json_value_get_object(res_val) : NULL;
            if (!res_obj || json_object_has_value_of_type(res_obj, "error", JSONString))
            {
                const char *err = res_obj && json_object_get_string(res_obj, "error")
                                      ? json_object_get_string(res_obj, "error")
                                      : "get_collection failed";
                printf("ERROR: %s\n", err);
                free(raw);
                close_connection(sock);
                if (res_val)
                    json_value_free(res_val);
                continue;
            }
            printf("SUCCESS: Detalii colecție\n");
            const char *title = json_object_get_string(res_obj, "title");
            const char *owner = json_object_get_string(res_obj, "owner");
            if (title)
                printf("title: %s\n", title);
            if (owner)
                printf("owner: %s\n", owner);
            JSON_Array *arr = json_object_get_array(res_obj, "movies");
            size_t count = arr ? json_array_get_count(arr) : 0;
            for (size_t i = 0; i < count; i++)
            {
                JSON_Object *mv = json_array_get_object(arr, i);
                long long mid = (long long)json_object_get_number(mv, "id");
                const char *mtitle = json_object_get_string(mv, "title");
                printf("#%lld: %s\n", mid, mtitle ? mtitle : "");
            }
            free(raw);
            close_connection(sock);
            if (res_val)
                json_value_free(res_val);
            continue;
        }

        if (strcmp(command, "delete_collection") == 0)
        {
            if (!jwt_token[0])
            {
                printf("ERROR: No JWT token, run get_access first\n");
                continue;
            }
            char id_buf[MAX_ID_LEN + 1];
            printf("id=");
            fflush(stdout);
            if (!fgets(id_buf, sizeof id_buf, stdin))
            {
                printf("ERROR: Failed to read id\n");
                continue;
            }
            id_buf[strcspn(id_buf, "\n")] = '\0';
            char endpoint[BUFLEN];
            int en = snprintf(endpoint, sizeof endpoint, DELETE_COLLECTION_ENDPOINT_FMT, id_buf);
            if (en < 0 || (size_t)en >= sizeof endpoint)
            {
                printf("ERROR: Endpoint too long\n");
                continue;
            }
            char request[BUFLEN];
            int rn = snprintf(request, sizeof request,
                              "DELETE %s HTTP/1.1\r\n"
                              "Host: %s:%d\r\n"
                              "Authorization: Bearer %s\r\n"
                              "Connection: close\r\n"
                              "\r\n",
                              endpoint, SERVER_HOST, SERVER_PORT, jwt_token);
            if (rn < 0 || (size_t)rn >= sizeof request)
            {
                printf("ERROR: Request too long\n");
                continue;
            }
            int sockfd = open_connection(SERVER_HOST, SERVER_PORT, AF_INET, SOCK_STREAM, 0);
            send_to_server(sockfd, request);
            char *raw = receive_from_server(sockfd);
            char *body = strstr(raw, "\r\n\r\n");
            JSON_Value *res_val = json_parse_string(body ? body + 4 : raw);
            JSON_Object *res_obj = res_val ? json_value_get_object(res_val) : NULL;
            if (res_obj && !json_object_has_value_of_type(res_obj, "error", JSONString))
            {
                printf("SUCCESS: Colecție ștearsă\n");
            }
            else
            {
                const char *err = res_obj && json_object_get_string(res_obj, "error")
                                      ? json_object_get_string(res_obj, "error")
                                      : "delete_collection failed";
                printf("ERROR: %s\n", err);
            }
            free(raw);
            close_connection(sockfd);
            if (res_val)
                json_value_free(res_val);
            continue;
        }
        if (strcmp(command, "add_movie_to_collection") == 0)
        {
            if (!jwt_token[0])
            {
                printf("ERROR: No JWT token, run get_access first\n");
                continue;
            }
            char coll_buf[MAX_ID_LEN + 1];
            printf("collection_id=");
            fflush(stdout);
            if (!fgets(coll_buf, sizeof coll_buf, stdin))
            {
                printf("ERROR: Failed to read collection_id\n");
                continue;
            }
            coll_buf[strcspn(coll_buf, "\n")] = '\0';

            char movie_buf[MAX_ID_LEN + 1];
            printf("movie_id=");
            fflush(stdout);
            if (!fgets(movie_buf, sizeof movie_buf, stdin))
            {
                printf("ERROR: Failed to read movie_id\n");
                continue;
            }
            movie_buf[strcspn(movie_buf, "\n")] = '\0';

            JSON_Value *req_val = json_value_init_object();
            JSON_Object *req_obj = json_value_get_object(req_val);
            json_object_set_number(req_obj, "id", atoll(movie_buf));
            char *payload = json_serialize_to_string(req_val);
            size_t payload_len = strlen(payload);

            char endpoint[BUFLEN];
            int en = snprintf(endpoint, sizeof endpoint,
                              ADD_MOVIE_TO_COLLECTION_FMT,
                              coll_buf);
            if (en < 0 || (size_t)en >= sizeof endpoint)
            {
                printf("ERROR: Endpoint too long\n");
                json_free_serialized_string(payload);
                json_value_free(req_val);
                continue;
            }

            char request[BUFLEN];
            int rn = snprintf(request, sizeof request,
                              "POST %s HTTP/1.1\r\n"
                              "Host: %s:%d\r\n"
                              "Content-Type: application/json\r\n"
                              "Content-Length: %zu\r\n"
                              "Authorization: Bearer %s\r\n"
                              "Connection: close\r\n"
                              "\r\n"
                              "%s",
                              endpoint, SERVER_HOST, SERVER_PORT,
                              payload_len, jwt_token,
                              payload);
            if (rn < 0 || (size_t)rn >= sizeof request)
            {
                printf("ERROR: Request too long\n");
                json_free_serialized_string(payload);
                json_value_free(req_val);
                continue;
            }

            int sockfd = open_connection(SERVER_HOST, SERVER_PORT, AF_INET, SOCK_STREAM, 0);
            send_to_server(sockfd, request);
            char *raw = receive_from_server(sockfd);
            char *body = strstr(raw, "\r\n\r\n");
            JSON_Value *res_val = json_parse_string(body ? body + 4 : raw);
            JSON_Object *res_obj = res_val ? json_value_get_object(res_val) : NULL;

            if (res_obj && !json_object_has_value_of_type(res_obj, "error", JSONString))
            {
                printf("SUCCESS: Movie added to collection\n");
            }
            else
            {
                const char *err = res_obj && json_object_get_string(res_obj, "error")
                                      ? json_object_get_string(res_obj, "error")
                                      : "add_movie_to_collection failed";
                printf("ERROR: %s\n", err);
            }

            free(raw);
            close_connection(sockfd);
            json_free_serialized_string(payload);
            json_value_free(req_val);
            if (res_val)
                json_value_free(res_val);
            continue;
        }

        if (strcmp(command, "delete_movie_from_collection") == 0)
        {
            if (!jwt_token[0])
            {
                printf("ERROR: No JWT token, run get_access first\n");
                continue;
            }
            char coll_buf[MAX_ID_LEN + 1], mov_buf[MAX_ID_LEN + 1];
            printf("collection_id=");
            fflush(stdout);
            if (!fgets(coll_buf, sizeof coll_buf, stdin))
            {
                printf("ERROR: Failed to read collection_id\n");
                continue;
            }
            printf("movie_id=");
            fflush(stdout);
            if (!fgets(mov_buf, sizeof mov_buf, stdin))
            {
                printf("ERROR: Failed to read movie_id\n");
                continue;
            }
            coll_buf[strcspn(coll_buf, "\n")] = '\0';
            mov_buf[strcspn(mov_buf, "\n")] = '\0';

            char endpoint[BUFLEN];
            int en = snprintf(endpoint, sizeof endpoint,
                              DELETE_MOVIE_FROM_COLLECTION_FMT,
                              coll_buf, mov_buf);
            if (en < 0 || (size_t)en >= sizeof endpoint)
            {
                printf("ERROR: Endpoint too long\n");
                continue;
            }

            char request[BUFLEN];
            int rn = snprintf(request, sizeof request,
                              "DELETE %s HTTP/1.1\r\n"
                              "Host: %s:%d\r\n"
                              "Authorization: Bearer %s\r\n"
                              "Connection: close\r\n"
                              "\r\n",
                              endpoint, SERVER_HOST, SERVER_PORT, jwt_token);
            if (rn < 0 || (size_t)rn >= sizeof request)
            {
                printf("ERROR: Request too long\n");
                continue;
            }

            int sockfd = open_connection(SERVER_HOST, SERVER_PORT, AF_INET, SOCK_STREAM, 0);
            send_to_server(sockfd, request);
            char *raw = receive_from_server(sockfd);
            char *body = strstr(raw, "\r\n\r\n");
            JSON_Value *res_val = json_parse_string(body ? body + 4 : raw);
            JSON_Object *res_obj = res_val ? json_value_get_object(res_val) : NULL;

            if (res_obj && !json_object_has_value_of_type(res_obj, "error", JSONString))
            {
                printf("SUCCESS: Film șters din colecție\n");
            }
            else
            {
                const char *err = res_obj && json_object_get_string(res_obj, "error")
                                      ? json_object_get_string(res_obj, "error")
                                      : "delete_movie_from_collection failed";
                printf("ERROR: %s\n", err);
            }

            free(raw);
            close_connection(sockfd);
            if (res_val)
                json_value_free(res_val);
            continue;
        }
    }
    return 0;
}