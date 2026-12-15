package com.example.routes

import com.example.models.*
import com.example.services.TaskService
import io.ktor.http.*
import io.ktor.server.application.*
import io.ktor.server.auth.*
import io.ktor.server.auth.jwt.*
import io.ktor.server.request.*
import io.ktor.server.response.*
import io.ktor.server.routing.*
import kotlinx.serialization.Serializable

@Serializable
data class ErrorResponse(val error: String)

@Serializable
data class ValidationErrorResponse(val errors: List<ValidationError>)

fun Route.securedTaskRoutes(taskService: TaskService) {
    route("/api/tasks") {
        authenticate("auth-jwt") {
            get {
                val tasks = when (val result = taskService.getAllTasks()) {
                    is ServiceResult.Success -> result.data
                    else -> emptyList()
                }
                call.respond(tasks)
            }

            get("/{id}") {
                val id = call.parameters["id"]?.toIntOrNull()
                if (id == null) {
                    call.respond(HttpStatusCode.BadRequest, ErrorResponse("Invalid ID"))
                    return@get
                }
                when (val result = taskService.getTask(id)) {
                    is ServiceResult.Success -> call.respond(result.data)
                    is ServiceResult.NotFound -> call.respond(HttpStatusCode.NotFound, ErrorResponse(result.message))
                    else -> call.respond(HttpStatusCode.InternalServerError, ErrorResponse("Unexpected error"))
                }
            }

            post {
                val request = call.receive<CreateTaskRequest>()
                when (val result = taskService.createTask(request)) {
                    is ServiceResult.Success -> call.respond(HttpStatusCode.Created, result.data)
                    is ServiceResult.ValidationFailure -> call.respond(
                        HttpStatusCode.BadRequest,
                        ValidationErrorResponse(result.errors)
                    )
                    else -> call.respond(HttpStatusCode.InternalServerError, ErrorResponse("Failed to create task"))
                }
            }

            put("/{id}") {
                val id = call.parameters["id"]?.toIntOrNull()
                if (id == null) {
                    call.respond(HttpStatusCode.BadRequest, ErrorResponse("Invalid ID"))
                    return@put
                }
                val request = call.receive<CreateTaskRequest>()
                when (val result = taskService.updateTask(id, request)) {
                    is ServiceResult.Success -> call.respond(result.data)
                    is ServiceResult.ValidationFailure -> call.respond(
                        HttpStatusCode.BadRequest,
                        ValidationErrorResponse(result.errors)
                    )
                    is ServiceResult.NotFound -> call.respond(HttpStatusCode.NotFound, ErrorResponse(result.message))
                    else -> call.respond(HttpStatusCode.InternalServerError, ErrorResponse("Failed to update task"))
                }
            }

            patch("/{id}/toggle") {
                val id = call.parameters["id"]?.toIntOrNull()
                if (id == null) {
                    call.respond(HttpStatusCode.BadRequest, ErrorResponse("Invalid ID"))
                    return@patch
                }
                when (val result = taskService.toggleTask(id)) {
                    is ServiceResult.Success -> call.respond(result.data)
                    is ServiceResult.NotFound -> call.respond(HttpStatusCode.NotFound, ErrorResponse(result.message))
                    else -> call.respond(HttpStatusCode.InternalServerError, ErrorResponse("Failed to toggle task"))
                }
            }

            delete("/{id}") {
                val principal = call.principal<JWTPrincipal>()
                val role = principal?.payload?.getClaim("role")?.asString()

                if (role != "ADMIN") {
                    call.respond(
                        HttpStatusCode.Forbidden,
                        ErrorResponse("Admin access required")
                    )
                    return@delete
                }

                val id = call.parameters["id"]?.toIntOrNull()
                if (id == null) {
                    call.respond(HttpStatusCode.BadRequest, ErrorResponse("Invalid ID"))
                    return@delete
                }

                when (val result = taskService.deleteTask(id)) {
                    is ServiceResult.Success -> call.respond(HttpStatusCode.NoContent)
                    is ServiceResult.NotFound -> call.respond(HttpStatusCode.NotFound, ErrorResponse(result.message))
                    else -> call.respond(HttpStatusCode.InternalServerError, ErrorResponse("Failed to delete task"))
                }
            }
        }
    }
}
