import logging
import asab.web.rest
import asab.web.auth
import asab.web.tenant
import asab.exceptions
import asab.utils
import asab.contextvars

from .. import exceptions, AuditLogger
from ..api import local_authz
from ..models.const import ResourceId
from .random_name import propose_name
from . import schema


L = logging.getLogger(__name__)


class TenantHandler(object):
	"""
	Tenant management

	---
	tags: ["Tenants"]
	"""

	def __init__(self, app, tenant_svc):
		self.App = app
		self.TenantService = tenant_svc
		self.NameProposerService = app.get_service("seacatauth.NameProposerService")

		web_app = app.WebContainer.WebApp
		web_app.router.add_get("/tenants", self.search)
		web_app.router.add_put("/tenants", self.get_tenants_batch)

		web_app.router.add_post("/tenant", self.create)
		web_app.router.add_get("/tenant", self.list)
		web_app.router.add_get("/tenant/{tenant}", self.get)
		web_app.router.add_put("/tenant/{tenant}", self.update_tenant)
		web_app.router.add_delete("/tenant/{tenant}", self.delete)

		web_app.router.add_get("/tenant/{tenant}/credentials", self.list_assigned_credentials)

		web_app.router.add_get("/tenant_assign/{credentials_id}", self.get_tenants_by_credentials)
		web_app.router.add_put("/tenant_assign/{credentials_id}", self.set_tenants)
		web_app.router.add_post("/tenant_assign/{credentials_id}/{tenant}", self.assign_tenant)
		web_app.router.add_delete("/tenant_assign/{credentials_id}/{tenant}", self.unassign_tenant)

		web_app.router.add_put("/tenant_assign_many", self.bulk_assign_tenants)
		web_app.router.add_put("/tenant_unassign_many", self.bulk_unassign_tenants)

		web_app.router.add_get("/tenant_propose", self.propose_tenant_name)

		# Public endpoints
		web_app_public = app.PublicWebContainer.WebApp
		web_app_public.router.add_get("/tenant", self.list)


	@asab.web.tenant.allow_no_tenant
	@asab.web.auth.noauth
	# IMPORTANT: This endpoint needs to be compatible with asab.web.tenant.providers.WebTenantProvider
	async def list(self, request):
		"""
		List all registered tenant IDs

		Returns a list of all tenant IDs in the system.
		This endpoint is publicly accessible and requires no authentication.

		Example response:
		```json
		["acme-corp", "my-eshop", "test-tenant"]
		```
		"""
		result = await self.TenantService.list_tenant_ids()
		return asab.web.rest.json_response(request, data=result)


	@asab.web.tenant.allow_no_tenant
	async def search(self, request):
		"""
		Search tenants.

		Results include only the tenants that are authorized in the current session.
		To search all tenants, access to `authz:tenant:access` is required.

		---
		parameters:
		-	name: p
			in: query
			description: Page number
			schema:
				type: integer
		-	name: i
			in: query
			description: Items per page
			schema:
				type: integer
		-	name: f
			in: query
			description: Filter string
			schema:
				type: string
		"""
		authz = asab.contextvars.Authz.get()
		if not authz.has_resource_access(ResourceId.ACCESS_ALL_TENANTS):
			# List only tenants authorized in the current session
			# NOTE: This ignores pagination and filtering
			authorized_tenants = [t for t in authz.get_claim("resources", {}) if t != "*"]
			tenants = []
			count = 0
			for tenant in authorized_tenants:
				tenants.append(await self.TenantService.get_tenant(tenant))
				count += 1
			return asab.web.rest.json_response(request, data={"data": tenants, "count": count})

		page = int(request.query.get("p", 1)) - 1
		limit = request.query.get("i")
		if limit is not None:
			limit = int(limit)

		filter = request.query.get("f", "")
		if len(filter) == 0:
			filter = None

		provider = self.TenantService.get_provider()
		count = await provider.count(filter=filter)
		tenants = []
		async for tenant in provider.iterate(page, limit, filter):
			tenants.append(tenant)

		result = {
			"data": tenants,
			"count": count,
		}

		return asab.web.rest.json_response(request, data=result)


	async def get(self, request):
		"""
		Get tenant details

		Retrieve detailed information about a specific tenant.
		The tenant is determined from the URL path parameter.

		Example response:
		```json
		{
			"_id": "acme-corp",
			"label": "ACME Corporation",
			"description": "Primary tenant for ACME Corp",
			"data": {
				"email": "admin@acme.test",
				"department": "IT"
			},
			"managed_by": null
		}
		```
		---
		responses:
			200:
				description: Tenant details retrieved successfully
			404:
				description: Tenant not found
		"""
		tenant_id = asab.contextvars.Tenant.get()
		data = await self.TenantService.get_tenant(tenant_id)
		return asab.web.rest.json_response(request, data)


	@asab.web.rest.json_schema_handler(schema.CREATE_TENANT)
	@asab.web.tenant.allow_no_tenant
	@asab.web.auth.require(ResourceId.TENANT_CREATE)
	async def create(self, request, *, json_data):
		"""
		Create a new tenant

		Creates a new tenant with the specified ID and optional metadata.
		The tenant ID must be unique and cannot be changed once created.

		Example body:
		```json
		{
			"id": "acme-corp",
			"label": "ACME Corporation",
			"description": "Primary tenant for ACME Corp",
			"data": {
				"email": "admin@acme.test",
				"department": "IT"
			}
		}
		```

		Example response:
		```json
		{"id": "acme-corp"}
		```
		---
		parameters:
		-	name: assign_me
			in: query
			description:
				If set to true, automatically grants the creating user access to the tenant
				and assigns them the tenant admin role.
			schema:
				type: boolean
				default: false
		responses:
			200:
				description: Tenant created successfully
			400:
				description: Invalid request data or tenant ID already exists
			403:
				description: Insufficient permissions to create tenant
		"""
		authz = asab.contextvars.Authz.get()
		tenant_id = json_data["id"]

		# Create tenant
		tenant_id = await self.TenantService.create_tenant(
			tenant_id,
			label=json_data.get("label"),
			description=json_data.get("description"),
			data=json_data.get("data"),
			managed_by=json_data.get("managed_by"),
		)

		if asab.utils.string_to_boolean(request.query.get("assign_me", "false")):
			# Give the user access to the tenant
			role_service = self.App.get_service("seacatauth.RoleService")
			with local_authz(
				"seacatauth.TenantService",
				tenant=tenant_id,
				resources=[ResourceId.TENANT_ASSIGN, ResourceId.ROLE_ASSIGN],
			):
				with asab.contextvars.tenant_context(tenant_id):
					try:
						await self.TenantService.assign_tenant(authz.CredentialsId, tenant_id)
					except Exception as e:
						L.error(
							"Error assigning tenant: {}".format(e),
							exc_info=True,
							struct_data={"cid": authz.CredentialsId, "tenant": tenant_id}
						)

					# Assign the admin role to the user
					try:
						await role_service.assign_tenant_admin_role(authz.CredentialsId, tenant_id)
					except exceptions.RoleNotFoundError:
						L.debug("Tenant admin role not available.")

		return asab.web.rest.json_response(
			request, data={"id": tenant_id})

	@asab.web.rest.json_schema_handler(schema.UPDATE_TENANT)
	@asab.web.auth.require(ResourceId.TENANT_EDIT)
	async def update_tenant(self, request, *, json_data):
		"""
		Update tenant details

		Update the label, description, or custom data of an existing tenant.
		Only fields provided in the request body will be updated.

		Example body:
		```json
		{
			"label": "ACME Corp Inc.",
			"description": "Updated description",
			"data": {
				"email": "support@acmecorp.test",
				"department": "Engineering"
			}
		}
		```

		Example response:
		```json
		{
			"_id": "acme-corp",
			"label": "ACME Corp Inc.",
			"description": "Updated description",
			"data": {
				"email": "support@acmecorp.test",
				"department": "Engineering"
			}
		}
		```
		---
		responses:
			200:
				description: Tenant updated successfully
			400:
				description: Invalid request data
			403:
				description: Insufficient permissions to edit tenant
			404:
				description: Tenant not found
		"""
		tenant_id = asab.contextvars.Tenant.get()
		result = await self.TenantService.update_tenant(tenant_id, **json_data)
		return asab.web.rest.json_response(request, data=result)


	@asab.web.auth.require(ResourceId.TENANT_DELETE)
	async def delete(self, request):
		"""
		Delete a tenant

		Permanently removes a tenant and all associated data, including roles and role assignments.
		This action cannot be undone.

		Example response:
		```json
		{"result": "OK"}
		```
		---
		responses:
			200:
				description: Tenant deleted successfully
			403:
				description: Insufficient permissions to delete tenant
			404:
				description: Tenant not found
		"""
		tenant_id = asab.contextvars.Tenant.get()
		await self.TenantService.delete_tenant(tenant_id)
		return asab.web.rest.json_response(request, {"result": "OK"})


	@asab.web.rest.json_schema_handler(schema.SET_TENANTS)
	@asab.web.auth.require(ResourceId.TENANT_ASSIGN)
	@asab.web.tenant.allow_no_tenant
	async def set_tenants(self, request, *, json_data):
		"""
		Specify a set of accessible tenants for requested credentials ID

		The credentials entity will be granted access to the listed tenants
		and revoked access to the tenants that are not listed.
		The caller needs to have access to `authz:tenant:assign` resource for each tenant whose access
		is being granted or revoked.
		"""
		credentials_id = request.match_info["credentials_id"]
		data = await self.TenantService.set_tenants(
			credentials_id=credentials_id,
			tenants=json_data["tenants"]
		)

		return asab.web.rest.json_response(
			request,
			data=data,
			status=200 if data["result"] == "OK" else 400
		)


	@asab.web.auth.require(ResourceId.TENANT_ASSIGN)
	async def assign_tenant(self, request):
		"""
		Grant tenant access to credentials

		Grants a specific tenant access to the specified credentials.
		The tenant is determined from the URL path.

		Example response:
		```json
		{"result": "OK"}
		```
		---
		parameters:
		-	name: credentials_id
			in: path
			description: ID of the credentials to grant access to
			required: true
			schema:
				type: string
		-	name: tenant
			in: path
			description: ID of the tenant to grant access to
			required: true
			schema:
				type: string
		responses:
			200:
				description: Tenant access granted successfully
			400:
				description: Credentials or tenant not found
			403:
				description: Insufficient permissions to assign tenant
			409:
				description: Tenant already assigned to credentials
		"""
		tenant_id = asab.contextvars.Tenant.get()
		await self.TenantService.assign_tenant(
			request.match_info["credentials_id"],
			tenant_id,
		)
		return asab.web.rest.json_response(request, data={"result": "OK"})


	@asab.web.auth.require(ResourceId.TENANT_ASSIGN)
	async def unassign_tenant(self, request):
		"""
		Revoke tenant access from credentials

		Revokes access to a specific tenant from the specified credentials.
		Any tenant-specific roles assigned to the credentials are also removed.
		The tenant is determined from the URL path.

		Example response:
		```json
		{"result": "OK"}
		```
		---
		parameters:
		-	name: credentials_id
			in: path
			description: ID of the credentials to revoke access from
			required: true
			schema:
				type: string
		-	name: tenant
			in: path
			description: ID of the tenant to revoke access to
			required: true
			schema:
				type: string
		responses:
			200:
				description: Tenant access revoked successfully
			400:
				description: Credentials not found
			403:
				description: Insufficient permissions to unassign tenant
			404:
				description: Tenant not assigned to credentials
		"""
		tenant_id = asab.contextvars.Tenant.get()
		await self.TenantService.unassign_tenant(
			request.match_info["credentials_id"],
			tenant_id,
		)
		return asab.web.rest.json_response(request, data={"result": "OK"})


	async def list_assigned_credentials(self, request):
		"""
		List the IDs of credentials assigned to the tenant

		---
		parameters:
		-	name: p
			in: query
			description: Page number
			schema:
				type: integer
		-	name: i
			in: query
			description: Items per page
			schema:
				type: integer
		"""
		tenant_id = asab.contextvars.Tenant.get()
		p = request.query.get("p", 1)
		try:
			page = int(p) - 1
		except ValueError as e:
			raise asab.exceptions.ValidationError("Invalid 'p' (page) value: {}".format(p)) from e
		if page < 0:
			raise asab.exceptions.ValidationError("'p' (page) value must be 1 or greater")

		i = request.query.get("i")
		if i is None:
			limit = None
		else:
			try:
				limit = int(i)
			except ValueError as e:
				raise asab.exceptions.ValidationError("Invalid 'i' (limit) value: {}".format(i)) from e
			if limit < 0:
				raise asab.exceptions.ValidationError("'i' (limit) value must be 0 or greater")

		result = await self.TenantService.list_assigned_credentials(tenant_id, page=page, limit=limit)
		return asab.web.rest.json_response(request, result)


	@asab.web.auth.require(ResourceId.CREDENTIALS_ACCESS)
	@asab.web.tenant.allow_no_tenant
	async def get_tenants_by_credentials(self, request):
		"""
		Get list of tenants memberships of the requested credentials
		"""
		authz = asab.contextvars.Authz.get()
		tenants = await self.TenantService.get_tenants(request.match_info["credentials_id"])
		if not authz.has_resource_access(ResourceId.ACCESS_ALL_TENANTS):
			# Get the intersection of my tenants and the target tenants
			my_tenants = set(await self.TenantService.get_tenants(authz.CredentialsId))
			# Preserve ordering
			tenants = [
				tenant for tenant in tenants
				if tenant in my_tenants
			]

		return asab.web.rest.json_response(request, tenants)


	@asab.web.rest.json_schema_handler(schema.GET_TENANTS_BATCH)
	@asab.web.auth.require(ResourceId.CREDENTIALS_ACCESS)
	@asab.web.tenant.allow_no_tenant
	async def get_tenants_batch(self, request, *, json_data):
		"""
		Get list of tenant memberships for each listed credential ID
		"""
		authz = asab.contextvars.Authz.get()
		if not authz.has_resource_access(ResourceId.ACCESS_ALL_TENANTS):
			my_tenants = await self.TenantService.get_tenants(authz.CredentialsId)
		else:
			my_tenants = True  # All tenants

		response = {}
		for cid in json_data:
			tenants = await self.TenantService.get_tenants(cid)
			if not authz.has_resource_access(ResourceId.ACCESS_ALL_TENANTS):
				# Preserve ordering
				my_tenants_set = set(my_tenants)
				tenants = [tenant for tenant in tenants if tenant in my_tenants_set]
			response[cid] = tenants

		return asab.web.rest.json_response(request, response)


	@asab.web.tenant.allow_no_tenant
	async def propose_tenant_name(self, request):
		"""
		Propose name for a new tenant.
		"""
		tenant_id = propose_name()
		return asab.web.rest.json_response(request, {"tenant_id": tenant_id})


	@asab.web.rest.json_schema_handler(schema.BULK_ASSIGN_TENANTS)
	@asab.web.tenant.allow_no_tenant
	@asab.web.auth.require_superuser
	async def bulk_assign_tenants(self, request, *, json_data):
		"""
		Grant tenant access and/or assign roles to a list of credentials
		"""
		credential_service = self.TenantService.App.get_service("seacatauth.CredentialsService")
		role_service = self.TenantService.App.get_service("seacatauth.RoleService")

		# Validate that all the credentials exist
		for credential_id in json_data["credential_ids"]:
			try:
				await credential_service.detail(credential_id)
			except KeyError:
				raise asab.exceptions.ValidationError("Credentials not found: {}".format(credential_id))

		# Validate that tenants and their roles exists
		for tenant, roles in json_data["tenants"].items():
			if tenant != "*":
				try:
					await self.TenantService.get_tenant(tenant)
				except KeyError:
					raise asab.exceptions.ValidationError("Tenant not found: {}".format(tenant))
			for role in roles:
				t, _ = role.split("/", 1)
				if t != tenant:
					# Role is not listed under its proper tenant
					raise asab.exceptions.ValidationError("Role {!r} not found in tenant {!r}".format(role, tenant))
				try:
					await role_service.get(role)
				except KeyError:
					raise asab.exceptions.ValidationError("Role not found: {}".format(role))

		error_details = []
		for tenant, roles in json_data["tenants"].items():
			for credential_id in json_data["credential_ids"]:
				if tenant != "*":
					success = False
					try:
						await self.TenantService.assign_tenant(
							credential_id, tenant, verify_tenant=False, verify_credentials=False)
						success = True
					except asab.exceptions.Conflict:
						L.info("Skipping: Tenant already assigned.", struct_data={
							"cid": credential_id, "tenant": tenant})
						success = True
					except Exception as e:
						AuditLogger.warning("Cannot assign tenant", exc_info=True, struct_data={
							"cid": credential_id, "tenant_id": tenant, "reason": str(e)})
						error_details.append({"cid": credential_id, "tenant": tenant})
					if not success:
						continue

				if len(roles) == 0:
					continue

				for role in roles:
					try:
						await role_service.assign_role(
							credential_id, role, verify_role=False, verify_credentials=False, verify_tenant=False)
					except asab.exceptions.Conflict:
						L.info("Skipping: Role already assigned.", struct_data={
							"cid": credential_id, "role": role})
					except Exception as e:
						AuditLogger.warning("Cannot assign role", exc_info=True, struct_data={
							"cid": credential_id, "role": role, "reason": str(e)})
						error_details.append({"cid": credential_id, "role": role})

		data = {
			"error_count": len(error_details),
			"error_details": error_details,
			"result": "OK"}
		return asab.web.rest.json_response(request, data=data)


	@asab.web.rest.json_schema_handler(schema.BULK_UNASSIGN_TENANTS)
	@asab.web.tenant.allow_no_tenant
	@asab.web.auth.require_superuser
	async def bulk_unassign_tenants(self, request, *, json_data):
		"""
		Revoke tenant access and/or unassign roles from a list of credentials
		"""
		role_service = self.TenantService.App.get_service("seacatauth.RoleService")

		# Verify that roles are listed under their proper tenant
		for tenant, roles in json_data["tenants"].items():
			if roles == "UNASSIGN-TENANT":
				continue
			for role in roles:
				t, _ = role.split("/", 1)
				if t != tenant:
					raise asab.exceptions.ValidationError("Role {!r} not found in tenant {!r}".format(role, tenant))

		error_details = []
		for tenant, roles in json_data["tenants"].items():
			for credential_id in json_data["credential_ids"]:
				if roles == "UNASSIGN-TENANT":
					# If "UNASSIGN-TENANT" is provided instead of the role array
					# (e.g. `"my-tenant": "UNASSIGN-TENANT"`), revoke access to the tenant completely.
					# This also automatically unassigns all the tenant's roles
					if tenant == "*":
						raise asab.exceptions.ValidationError("Cannot unassign '*' because it is not a tenant.")
					try:
						await self.TenantService.unassign_tenant(credential_id, tenant)
					except KeyError:
						L.info("Skipping: Tenant not assigned.", struct_data={
							"cid": credential_id, "tenant": tenant})
					except Exception as e:
						AuditLogger.warning("Cannot unassign tenant", exc_info=True, struct_data={
							"cid": credential_id, "tenant_id": tenant, "reason": str(e)})
						error_details.append({"cid": credential_id, "tenant": tenant})
				else:
					# If any roles are listed under the tenant (e.g. `"my-tenant": ["my-tenant/user"]`),
					# unassign only those and keep the tenant access.
					for role in roles:
						try:
							await role_service.unassign_role(credential_id, role)
						except KeyError:
							L.info("Skipping: Role not assigned.", struct_data={
								"cid": credential_id, "role": role})
						except Exception as e:
							AuditLogger.warning("Cannot unassign role", exc_info=True, struct_data={
								"cid": credential_id, "role": role, "reason": str(e)})
							error_details.append({"cid": credential_id, "role": role})

		data = {
			"error_count": len(error_details),
			"error_details": error_details,
			"result": "OK"}
		return asab.web.rest.json_response(request, data=data)
