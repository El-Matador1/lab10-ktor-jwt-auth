package com.example

import com.example.repositories.InMemoryTaskRepository
import io.ktor.client.request.*
import io.ktor.client.statement.*
import io.ktor.http.*
import io.ktor.server.testing.*
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlin.test.*

class AuthAndSecuredTasksTest {

    private fun ApplicationTestBuilder.setupApp() {
        application { module(InMemoryTaskRepository()) }
    }

    private suspend fun ApplicationTestBuilder.login(username: String, password: String): String {
        val response = client.post("/api/auth/login") {
            contentType(ContentType.Application.Json)
            setBody("""{"username":"$username","password":"$password"}""")
        }
        assertEquals(HttpStatusCode.OK, response.status)
        return Json.parseToJsonElement(response.bodyAsText())
            .jsonObject["token"]!!.jsonPrimitive.content
    }

    @Test
    fun `unauthenticated requests to protected routes return 401`() = testApplication {
        setupApp()
        assertEquals(HttpStatusCode.Unauthorized, client.get("/api/tasks").status)
        assertEquals(
            HttpStatusCode.Unauthorized,
            client.get("/api/tasks") { bearerAuth("invalid.jwt.token") }.status
        )
    }

    @Test
    fun `login rejects invalid credentials and accepts valid credentials`() = testApplication {
        setupApp()
        val bad = client.post("/api/auth/login") {
            contentType(ContentType.Application.Json)
            setBody("""{"username":"alice","password":"wrong"}""")
        }
        assertEquals(HttpStatusCode.Unauthorized, bad.status)

        val token = login("alice", "alice123")
        assertTrue(token.isNotBlank())

        val me = client.get("/api/auth/me") { bearerAuth(token) }
        assertEquals(HttpStatusCode.OK, me.status)
        assertTrue(me.bodyAsText().contains("alice"))
    }

    @Test
    fun `register creates a new user and returns a valid JWT`() = testApplication {
        setupApp()
        val reg = client.post("/api/auth/register") {
            contentType(ContentType.Application.Json)
            setBody("""{"username":"charlie","password":"secret123"}""")
        }
        assertEquals(HttpStatusCode.Created, reg.status)
        assertTrue(reg.bodyAsText().contains("charlie"))

        val duplicate = client.post("/api/auth/register") {
            contentType(ContentType.Application.Json)
            setBody("""{"username":"charlie","password":"secret123"}""")
        }
        assertEquals(HttpStatusCode.Conflict, duplicate.status)
    }

    @Test
    fun `role-based authorization allows USER create and only ADMIN delete`() = testApplication {
        setupApp()
        val userToken = login("alice", "alice123")
        val adminToken = login("admin", "admin123")

        // User creates a task
        val created = client.post("/api/tasks") {
            bearerAuth(userToken)
            contentType(ContentType.Application.Json)
            setBody("""{"title":"Secured Task","description":"Protected","priority":4}""")
        }
        assertEquals(HttpStatusCode.Created, created.status)

        // User can read tasks
        val list = client.get("/api/tasks") { bearerAuth(userToken) }
        assertEquals(HttpStatusCode.OK, list.status)
        assertTrue(list.bodyAsText().contains("Secured Task"))

        // User cannot delete (403 Forbidden)
        val forbidden = client.delete("/api/tasks/1") { bearerAuth(userToken) }
        assertEquals(HttpStatusCode.Forbidden, forbidden.status)

        // Admin can delete (204 No Content)
        val deleted = client.delete("/api/tasks/1") { bearerAuth(adminToken) }
        assertEquals(HttpStatusCode.NoContent, deleted.status)
    }
}
