package com.routermanager.core.http

import com.routermanager.core.model.RouterError
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.net.ConnectException
import java.net.HttpURLConnection
import java.net.Inet4Address
import java.net.InetAddress
import java.net.NoRouteToHostException
import java.net.SocketTimeoutException
import java.net.URL
import java.net.URLEncoder
import java.net.UnknownHostException
import java.nio.charset.StandardCharsets

data class HttpResponse(
    val code: Int,
    val bodyBytes: ByteArray,
    val headers: Map<String, List<String>>,
    val locationHeader: String? = null
) {
    val bodyText: String
        get() = String(bodyBytes, StandardCharsets.UTF_8)

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is HttpResponse) return false
        return code == other.code && bodyBytes.contentEquals(other.bodyBytes)
    }

    override fun hashCode(): Int {
        return 31 * code + bodyBytes.contentHashCode()
    }
}

sealed class HttpResult {
    data class Ok(val response: HttpResponse) : HttpResult()
    data class Err(val error: RouterError) : HttpResult()
}

/**
 * Lightweight local-only HTTP client built directly on HttpURLConnection (0 KB added vs OkHttp).
 * Refuses any non-private/non-local host so router credentials can never leave the LAN.
 */
class LocalHttpClient(
    private val connectTimeoutMs: Int = 5000,
    private val readTimeoutMs: Int = 8000,
    private val allowLoopbackForTests: Boolean = false
) {
    private val cookies = LinkedHashMap<String, String>()
    private var basicAuthHeader: String? = null

    fun clearSession() {
        cookies.clear()
        basicAuthHeader = null
    }

    fun setBasicAuth(username: String, password: String) {
        val raw = "$username:$password".toByteArray(StandardCharsets.ISO_8859_1)
        val encoded = base64Encode(raw)
        basicAuthHeader = "Basic $encoded"
    }

    fun get(baseUrl: String, path: String): HttpResult {
        return execute(baseUrl, path, method = "GET", contentType = null, body = null)
    }

    fun postForm(baseUrl: String, path: String, form: Map<String, String>): HttpResult {
        val encoded = form.entries.joinToString("&") { (k, v) ->
            "${URLEncoder.encode(k, "UTF-8")}=${URLEncoder.encode(v, "UTF-8")}"
        }.toByteArray(StandardCharsets.UTF_8)
        return execute(
            baseUrl = baseUrl,
            path = path,
            method = "POST",
            contentType = "application/x-www-form-urlencoded",
            body = encoded
        )
    }

    fun postRaw(
        baseUrl: String,
        path: String,
        contentType: String,
        body: ByteArray
    ): HttpResult {
        return execute(baseUrl, path, method = "POST", contentType = contentType, body = body)
    }

    fun postMultipartFile(
        baseUrl: String,
        path: String,
        fieldName: String,
        fileName: String,
        fileBytes: ByteArray,
        extraFields: Map<String, String> = emptyMap()
    ): HttpResult {
        val boundary = "----RouterManagerBoundary7e2a"
        val out = ByteArrayOutputStream()
        for ((key, value) in extraFields) {
            out.write("--$boundary\r\n".toByteArray(StandardCharsets.UTF_8))
            out.write("Content-Disposition: form-data; name=\"$key\"\r\n\r\n".toByteArray(StandardCharsets.UTF_8))
            out.write("$value\r\n".toByteArray(StandardCharsets.UTF_8))
        }
        out.write("--$boundary\r\n".toByteArray(StandardCharsets.UTF_8))
        out.write(
            "Content-Disposition: form-data; name=\"$fieldName\"; filename=\"$fileName\"\r\n".toByteArray(StandardCharsets.UTF_8)
        )
        out.write("Content-Type: application/octet-stream\r\n\r\n".toByteArray(StandardCharsets.UTF_8))
        out.write(fileBytes)
        out.write("\r\n--$boundary--\r\n".toByteArray(StandardCharsets.UTF_8))

        return execute(
            baseUrl = baseUrl,
            path = path,
            method = "POST",
            contentType = "multipart/form-data; boundary=$boundary",
            body = out.toByteArray()
        )
    }

    private fun execute(
        baseUrl: String,
        path: String,
        method: String,
        contentType: String?,
        body: ByteArray?
    ): HttpResult {
        val normalizedBase = baseUrl.trimEnd('/')
        val normalizedPath = if (path.startsWith("/")) path else "/$path"
        val fullUrl = "$normalizedBase$normalizedPath"

        val url = try {
            URL(fullUrl)
        } catch (e: Exception) {
            return HttpResult.Err(RouterError.InvalidInput("عنوان المودم غير صالح: $baseUrl"))
        }

        if (!isAllowedLocalHost(url.host)) {
            return HttpResult.Err(RouterError.NonLocalAddressRejected(url.host))
        }

        if (url.protocol != "http" && url.protocol != "https") {
            return HttpResult.Err(RouterError.InvalidInput("البروتوكول غير مدعوم: ${url.protocol}"))
        }

        var conn: HttpURLConnection? = null
        return try {
            conn = (url.openConnection() as HttpURLConnection).apply {
                requestMethod = method
                connectTimeout = connectTimeoutMs
                readTimeout = readTimeoutMs
                instanceFollowRedirects = false
                useCaches = false
                setRequestProperty("Accept", "text/html,application/xhtml+xml,application/octet-stream,*/*")
                setRequestProperty("Connection", "close")
                if (cookies.isNotEmpty()) {
                    val cookieHeader = cookies.entries.joinToString("; ") { "${it.key}=${it.value}" }
                    setRequestProperty("Cookie", cookieHeader)
                }
                basicAuthHeader?.let { setRequestProperty("Authorization", it) }
                if (body != null) {
                    doOutput = true
                    if (contentType != null) {
                        setRequestProperty("Content-Type", contentType)
                    }
                    setFixedLengthStreamingMode(body.size)
                    outputStream.use { it.write(body) }
                }
            }

            val code = conn.responseCode
            captureCookies(conn.headerFields)
            val stream = if (code >= 400) conn.errorStream else conn.inputStream
            val bytes = stream?.use { readAllBytesLimited(it, MAX_RESPONSE_BYTES) } ?: ByteArray(0)
            val location = conn.getHeaderField("Location")

            HttpResult.Ok(
                HttpResponse(
                    code = code,
                    bodyBytes = bytes,
                    headers = conn.headerFields.filterKeys { it != null }.mapKeys { it.key!! },
                    locationHeader = location
                )
            )
        } catch (_: SocketTimeoutException) {
            HttpResult.Err(RouterError.ConnectionTimeout(url.host))
        } catch (_: NoRouteToHostException) {
            HttpResult.Err(RouterError.NotOnSameNetwork())
        } catch (_: ConnectException) {
            HttpResult.Err(RouterError.RouterNotFound(url.host))
        } catch (_: UnknownHostException) {
            HttpResult.Err(RouterError.RouterNotFound(url.host))
        } catch (e: IOException) {
            HttpResult.Err(RouterError.Unexpected(e.message ?: "خطأ في الاتصال بالشبكة المحلية."))
        } finally {
            conn?.disconnect()
        }
    }

    private fun captureCookies(headers: Map<String?, List<String>>) {
        val setCookies = headers.entries
            .firstOrNull { it.key.equals("Set-Cookie", ignoreCase = true) }
            ?.value ?: return
        for (raw in setCookies) {
            val pair = raw.substringBefore(";").trim()
            val eq = pair.indexOf('=')
            if (eq > 0) {
                val name = pair.substring(0, eq).trim()
                val value = pair.substring(eq + 1).trim()
                if (value.isEmpty() || value.equals("deleted", ignoreCase = true)) {
                    cookies.remove(name)
                } else {
                    cookies[name] = value
                }
            }
        }
    }

    private fun readAllBytesLimited(input: java.io.InputStream, maxBytes: Int): ByteArray {
        val buffer = ByteArray(4096)
        val out = ByteArrayOutputStream()
        var total = 0
        while (true) {
            val read = input.read(buffer)
            if (read <= 0) break
            total += read
            if (total > maxBytes) {
                throw IOException("تجاوز حجم الاستجابة الحد الآمن.")
            }
            out.write(buffer, 0, read)
        }
        return out.toByteArray()
    }

    fun isAllowedLocalHost(host: String): Boolean {
        val cleaned = host.trim().removePrefix("[").removeSuffix("]")
        if (cleaned.isEmpty()) return false
        if (cleaned.equals("localhost", ignoreCase = true)) {
            return allowLoopbackForTests
        }
        val ipMatch = IPV4_REGEX.matchEntire(cleaned) ?: return false
        val octets = ipMatch.groupValues.drop(1).map { it.toIntOrNull() ?: return false }
        if (octets.any { it !in 0..255 }) return false
        val a = octets[0]
        val b = octets[1]
        if (a == 127) return allowLoopbackForTests
        if (a == 10) return true
        if (a == 172 && b in 16..31) return true
        if (a == 192 && b == 168) return true
        if (a == 169 && b == 254) return true
        return false
    }

    companion object {
        private const val MAX_RESPONSE_BYTES = 4 * 1024 * 1024 // 4 MB safety cap
        private val IPV4_REGEX = Regex("^(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})$")

        private const val BASE64_CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"

        internal fun base64Encode(input: ByteArray): String {
            val sb = StringBuilder(((input.size + 2) / 3) * 4)
            var i = 0
            while (i < input.size) {
                val b0 = input[i].toInt() and 0xFF
                val b1 = if (i + 1 < input.size) input[i + 1].toInt() and 0xFF else 0
                val b2 = if (i + 2 < input.size) input[i + 2].toInt() and 0xFF else 0
                sb.append(BASE64_CHARS[b0 shr 2])
                sb.append(BASE64_CHARS[((b0 and 0x03) shl 4) or (b1 shr 4)])
                if (i + 1 < input.size) {
                    sb.append(BASE64_CHARS[((b1 and 0x0F) shl 2) or (b2 shr 6)])
                } else {
                    sb.append('=')
                }
                if (i + 2 < input.size) {
                    sb.append(BASE64_CHARS[b2 and 0x3F])
                } else {
                    sb.append('=')
                }
                i += 3
            }
            return sb.toString()
        }
    }
}
