import json, sys

ERR = {
    "400": {"$ref": "#/components/responses/BadRequest"},
    "401": {"$ref": "#/components/responses/Unauthorized"},
    "404": {"$ref": "#/components/responses/NotFound"},
    "500": {"$ref": "#/components/responses/ServerError"},
}
def ref(n): return {"$ref": f"#/components/schemas/{n}"}
def arr(n): return {"type": "array", "items": ref(n)}
def ok(schema=None, desc="Success"):
    r = {"description": desc}
    if schema: r["content"] = {"application/json": {"schema": schema}}
    return r
def body(schema): return {"required": True, "content": {"application/json": {"schema": schema}}}
def pp(name, desc="", t="string"):
    return {"name": name, "in": "path", "required": True, "description": desc, "schema": {"type": t}}
def qp(name, desc="", t="string", enum=None):
    s = {"type": t}
    if enum: s["enum"] = enum
    return {"name": name, "in": "query", "required": False, "description": desc, "schema": s}
PAGE = [{"$ref": "#/components/parameters/page"}, {"$ref": "#/components/parameters/pageSize"}]
def op(tag, summary, desc="", params=None, req=None, resp=None, code="200", errs=("400","401","404","500")):
    o = {"tags": [tag], "summary": summary, "description": desc or summary}
    if params: o["parameters"] = params
    if req: o["requestBody"] = body(req)
    o["responses"] = {code: resp or ok()}
    for e in errs: o["responses"][e] = ERR[e]
    return o

def obj(props, required=None):
    s = {"type": "object", "properties": props}
    if required: s["required"] = required
    return s
S = {"type": "string"}; I = {"type": "integer"}; N = {"type": "number"}; B = {"type": "boolean"}
D = {"type": "string", "format": "date"}; DT = {"type": "string", "format": "date-time"}
def E(*v): return {"type": "string", "enum": list(v)}

def paged(item):
    return obj({"data": arr(item), "page": I, "pageSize": I, "totalItems": I, "totalPages": I})

COMMON_SCHEMAS = {
    "Error": obj({"code": S, "message": S, "details": {"type": "array", "items": S}}, ["code", "message"]),
    "Address": obj({
        "addressId": S, "type": E("billing", "shipping", "site", "warehouse"),
        "line1": S, "line2": S, "city": S, "state": S, "postalCode": S, "country": S, "isPrimary": B},
        ["line1", "city", "postalCode", "country"]),
}
COMMON_COMPONENTS = {
    "securitySchemes": {"bearerAuth": {"type": "http", "scheme": "bearer", "bearerFormat": "JWT"}},
    "parameters": {
        "page": {"name": "page", "in": "query", "description": "Page number (1-based)", "schema": {"type": "integer", "minimum": 1, "default": 1}},
        "pageSize": {"name": "pageSize", "in": "query", "description": "Items per page", "schema": {"type": "integer", "minimum": 1, "maximum": 200, "default": 50}},
    },
    "responses": {
        "BadRequest": {"description": "Invalid request", "content": {"application/json": {"schema": ref("Error")}}},
        "Unauthorized": {"description": "Missing or invalid JWT", "content": {"application/json": {"schema": ref("Error")}}},
        "NotFound": {"description": "Resource not found", "content": {"application/json": {"schema": ref("Error")}}},
        "ServerError": {"description": "Internal server error", "content": {"application/json": {"schema": ref("Error")}}},
    },
}

OKTA_ISSUER = "https://oktaforai.oktapreview.com/oauth2/aus17dux32odxoHrq1d8"
OKTA_SCOPES = {
    "inventory:read": "Read products, categories, warehouses and stock",
    "inventory:write": "Create, update and delete products, categories, warehouses and stock",
}
OKTA_OAUTH2 = {
    "type": "oauth2",
    "description": "OAuth 2.0 access tokens (JWT) issued by the Okta custom authorization server " + OKTA_ISSUER,
    "flows": {
        "authorizationCode": {"authorizationUrl": OKTA_ISSUER + "/v1/authorize", "tokenUrl": OKTA_ISSUER + "/v1/token", "scopes": OKTA_SCOPES},
        "clientCredentials": {"tokenUrl": OKTA_ISSUER + "/v1/token", "scopes": OKTA_SCOPES},
    },
}

def protect_with_okta(spec):
    """Swap bearerAuth for Okta OAuth2 and assign a required scope to every operation."""
    spec["components"]["securitySchemes"] = {"oauth2": OKTA_OAUTH2}
    spec["components"]["responses"]["Forbidden"] = {"description": "Token is valid but lacks the required scope", "content": {"application/json": {"schema": ref("Error")}}}
    spec["security"] = [{"oauth2": ["inventory:read"]}]
    for item in spec["paths"].values():
        for method, o in item.items():
            scope = "inventory:read" if method == "get" else "inventory:write"
            o["security"] = [{"oauth2": [scope]}]
            o["responses"]["403"] = {"$ref": "#/components/responses/Forbidden"}
    return spec

def protect_with_api_key(spec):
    """API key sent in the standard Authorization header: `Authorization: Bearer <api-key>`."""
    spec["components"]["securitySchemes"] = {"apiKeyAuth": {
        "type": "http", "scheme": "bearer", "bearerFormat": "API key",
        "description": "API key issued to your integration, sent as `Authorization: Bearer <api-key>`."}}
    spec["components"]["responses"]["Unauthorized"]["description"] = "Missing or invalid API key"
    spec["security"] = [{"apiKeyAuth": []}]
    return spec

# ---------------------------------------------------------------- CUSTOMERS
def customers():
    T = "Customers"
    cid = pp("customerId", "Summit customer ID")
    schemas = dict(COMMON_SCHEMAS)
    cust_props = {
        "customerId": S, "customerNumber": S, "companyName": S,
        "customerType": E("business", "individual", "government", "dealer"),
        "status": E("active", "inactive", "on_hold", "prospect"),
        "segment": S, "industry": S, "taxId": S, "website": S, "email": S, "phone": S,
        "paymentTerms": E("prepaid", "net_15", "net_30", "net_60"),
        "creditLimit": N, "currency": S, "accountManagerId": S, "tags": {"type": "array", "items": S},
        "createdAt": DT, "updatedAt": DT}
    schemas.update({
        "Customer": obj(cust_props, ["customerId", "companyName", "customerType", "status"]),
        "CustomerInput": obj({k: v for k, v in cust_props.items() if k not in ("customerId", "customerNumber", "createdAt", "updatedAt")}, ["companyName", "customerType"]),
        "CustomerPage": paged("Customer"),
        "CustomerSearchRequest": obj({
            "query": S, "status": arr_s(), "customerType": arr_s(), "segment": arr_s(),
            "accountManagerId": S, "createdFrom": D, "createdTo": D,
            "page": I, "pageSize": I, "sortBy": S, "sortOrder": E("asc", "desc")}),
        "Contact": obj({
            "contactId": S, "firstName": S, "lastName": S, "jobTitle": S, "email": S,
            "phone": S, "mobile": S, "isPrimary": B, "receivesInvoices": B, "notes": S},
            ["firstName", "lastName", "email"]),
        "Note": obj({"noteId": S, "text": S, "author": S, "createdAt": DT}, ["text"]),
        "CustomerSummary": obj({
            "customerId": S, "companyName": S, "contactCount": I, "addressCount": I, "noteCount": I, "lastContactedAt": DT}),
        "ActivityEntry": obj({"activityId": S, "type": S, "description": S, "performedBy": S, "timestamp": DT}),
        "Segment": obj({"segmentId": S, "name": S, "description": S, "customerCount": I}),
        "ExportRequest": obj({"format": E("csv", "xlsx"), "filters": ref("CustomerSearchRequest")}, ["format"]),
    })
    p = {}
    p["/customers"] = {
        "get": op(T, "List customers", "Paginated customer list", PAGE + [qp("status"), qp("segment")], resp=ok(ref("CustomerPage"))),
        "post": op(T, "Create customer", req=ref("CustomerInput"), resp=ok(ref("Customer"), "Created"), code="201"),
    }
    p["/customers/search"] = {"post": op(T, "Search customers", "Search by name, status, type, segment, owner and date", req=ref("CustomerSearchRequest"), resp=ok(ref("CustomerPage")))}
    p["/customers/export"] = {"post": op(T, "Export customers", "Export matching customers as CSV/XLSX", req=ref("ExportRequest"),
        resp={"description": "File", "content": {"application/octet-stream": {"schema": {"type": "string", "format": "binary"}}}})}
    p["/customers/segments"] = {"get": op(T, "List customer segments", resp=ok(arr("Segment")))}
    p["/customers/{customerId}"] = {
        "get": op(T, "Get customer", params=[cid], resp=ok(ref("Customer"))),
        "put": op(T, "Update customer", params=[cid], req=ref("CustomerInput"), resp=ok(ref("Customer"))),
        "delete": op(T, "Deactivate customer", "Soft-deletes (deactivates) the customer", params=[cid], resp=ok(None, "Deleted"), code="204"),
    }
    p["/customers/{customerId}/summary"] = {"get": op(T, "Customer summary", "Contact, address and note counts and last-contacted time", [cid], resp=ok(ref("CustomerSummary")))}
    p["/customers/{customerId}/contacts"] = {
        "get": op("Contacts", "List contacts", params=[cid], resp=ok(arr("Contact"))),
        "post": op("Contacts", "Add contact", params=[cid], req=ref("Contact"), resp=ok(ref("Contact"), "Created"), code="201"),
    }
    cont = pp("contactId", "Contact ID")
    p["/customers/{customerId}/contacts/{contactId}"] = {
        "put": op("Contacts", "Update contact", params=[cid, cont], req=ref("Contact"), resp=ok(ref("Contact"))),
        "delete": op("Contacts", "Remove contact", params=[cid, cont], resp=ok(None, "Deleted"), code="204"),
    }
    p["/customers/{customerId}/addresses"] = {
        "get": op("Addresses", "List addresses", params=[cid], resp=ok(arr("Address"))),
        "post": op("Addresses", "Add address", params=[cid], req=ref("Address"), resp=ok(ref("Address"), "Created"), code="201"),
    }
    adr = pp("addressId", "Address ID")
    p["/customers/{customerId}/addresses/{addressId}"] = {
        "put": op("Addresses", "Update address", params=[cid, adr], req=ref("Address"), resp=ok(ref("Address"))),
        "delete": op("Addresses", "Remove address", params=[cid, adr], resp=ok(None, "Deleted"), code="204"),
    }
    p["/customers/{customerId}/notes"] = {
        "get": op("Customer History", "List notes", params=[cid], resp=ok(arr("Note"))),
        "post": op("Customer History", "Add note", params=[cid], req=ref("Note"), resp=ok(ref("Note"), "Created"), code="201"),
    }
    p["/customers/{customerId}/activity"] = {"get": op("Customer History", "Activity log", params=[cid] + PAGE, resp=ok(arr("ActivityEntry")))}
    return finish("Summit Customers API", "Customer management for Summit: customers, contacts, addresses, notes and activity.",
                  "3.1.0", "/apis/customers-api/v1", p, schemas)

def arr_s(): return {"type": "array", "items": S}

# --------------------------------------------------------- INVENTORY / OPS
def operations():
    schemas = dict(COMMON_SCHEMAS)
    prod_props = {
        "productId": S, "sku": S, "name": S, "description": S, "categoryId": S, "brand": S, "model": S,
        "unitOfMeasure": S, "unitCost": N, "listPrice": N,
        "reorderPoint": I, "reorderQuantity": I, "serialTracked": B,
        "status": E("active", "discontinued", "draft"), "weightKg": N, "createdAt": DT, "updatedAt": DT}
    schemas.update({
        "Product": obj(prod_props, ["productId", "sku", "name"]),
        "ProductInput": obj({k: v for k, v in prod_props.items() if k not in ("productId", "createdAt", "updatedAt")}, ["sku", "name"]),
        "ProductPage": paged("Product"),
        "ProductSearchRequest": obj({"query": S, "categoryIds": arr_s(), "brands": arr_s(), "status": S, "page": I, "pageSize": I}),
        "Category": obj({"categoryId": S, "name": S, "parentCategoryId": S, "description": S}, ["name"]),
        "Warehouse": obj({"warehouseId": S, "code": S, "name": S, "address": ref("Address"), "managerId": S, "status": E("active", "inactive")}, ["code", "name"]),
        "StockLevel": obj({"productId": S, "sku": S, "warehouseId": S, "onHand": I, "reserved": I, "available": I}),
        "StockLevelPage": paged("StockLevel"),
        "StockAdjustment": obj({"productId": S, "warehouseId": S, "quantityDelta": I,
            "reason": E("count_correction", "damage", "loss", "found", "return_to_stock", "other"), "notes": S}, ["productId", "warehouseId", "quantityDelta", "reason"]),
        "StockMovement": obj({"movementId": S, "productId": S, "warehouseId": S,
            "type": E("receipt", "shipment", "adjustment", "transfer_in", "transfer_out"),
            "quantity": I, "reference": S, "performedBy": S, "timestamp": DT}),
        "TransferInput": obj({"fromWarehouseId": S, "toWarehouseId": S, "lines": {"type": "array", "items": obj({"productId": S, "quantity": I}, ["productId", "quantity"])}, "notes": S}, ["fromWarehouseId", "toWarehouseId", "lines"]),
        "Transfer": obj({"transferId": S, "fromWarehouseId": S, "toWarehouseId": S, "status": E("pending", "in_transit", "completed", "cancelled"),
            "lines": {"type": "array", "items": obj({"productId": S, "quantity": I})}, "createdAt": DT, "completedAt": DT}),
    })
    p = {}
    pid, wid = pp("productId", "Product ID"), pp("warehouseId", "Warehouse ID")
    p["/products"] = {
        "get": op("Products", "List products", params=PAGE + [qp("categoryId"), qp("status")], resp=ok(ref("ProductPage"))),
        "post": op("Products", "Create product", req=ref("ProductInput"), resp=ok(ref("Product"), "Created"), code="201"),
    }
    p["/products/search"] = {"post": op("Products", "Search products", req=ref("ProductSearchRequest"), resp=ok(ref("ProductPage")))}
    p["/products/{productId}"] = {
        "get": op("Products", "Get product", params=[pid], resp=ok(ref("Product"))),
        "put": op("Products", "Update product", params=[pid], req=ref("ProductInput"), resp=ok(ref("Product"))),
        "delete": op("Products", "Discontinue product", params=[pid], resp=ok(None, "Deleted"), code="204"),
    }
    cat = pp("categoryId", "Category ID")
    p["/categories"] = {
        "get": op("Products", "List categories", resp=ok(arr("Category"))),
        "post": op("Products", "Create category", req=ref("Category"), resp=ok(ref("Category"), "Created"), code="201"),
    }
    p["/categories/{categoryId}"] = {
        "put": op("Products", "Update category", params=[cat], req=ref("Category"), resp=ok(ref("Category"))),
        "delete": op("Products", "Delete category", params=[cat], resp=ok(None, "Deleted"), code="204"),
    }
    p["/warehouses"] = {
        "get": op("Warehouses", "List warehouses", resp=ok(arr("Warehouse"))),
        "post": op("Warehouses", "Create warehouse", req=ref("Warehouse"), resp=ok(ref("Warehouse"), "Created"), code="201"),
    }
    p["/warehouses/{warehouseId}"] = {
        "get": op("Warehouses", "Get warehouse", params=[wid], resp=ok(ref("Warehouse"))),
        "put": op("Warehouses", "Update warehouse", params=[wid], req=ref("Warehouse"), resp=ok(ref("Warehouse"))),
    }
    p["/inventory"] = {"get": op("Inventory", "Stock levels", "On-hand, reserved and available quantities",
        PAGE + [qp("warehouseId"), qp("productId"), qp("categoryId")], resp=ok(ref("StockLevelPage")))}
    p["/inventory/low-stock"] = {"get": op("Inventory", "Low-stock items", "Products at or below reorder point", [qp("warehouseId")], resp=ok(arr("StockLevel")))}
    p["/inventory/movements"] = {"get": op("Inventory", "Stock movement history", params=PAGE + [qp("productId"), qp("warehouseId"), qp("from", "", "string"), qp("to", "", "string")], resp=ok(arr("StockMovement")))}
    p["/inventory/adjustments"] = {"post": op("Inventory", "Adjust stock", req=ref("StockAdjustment"), resp=ok(ref("StockMovement"), "Created"), code="201")}
    p["/inventory/{productId}"] = {"get": op("Inventory", "Stock for a product across warehouses", params=[pid], resp=ok(arr("StockLevel")))}
    tid = pp("transferId", "Transfer ID")
    p["/inventory/transfers"] = {
        "get": op("Inventory", "List transfers", params=PAGE + [qp("status")], resp=ok(arr("Transfer"))),
        "post": op("Inventory", "Create warehouse transfer", req=ref("TransferInput"), resp=ok(ref("Transfer"), "Created"), code="201"),
    }
    p["/inventory/transfers/{transferId}"] = {"get": op("Inventory", "Get transfer", params=[tid], resp=ok(ref("Transfer")))}
    p["/inventory/transfers/{transferId}/complete"] = {"post": op("Inventory", "Complete transfer", params=[tid], resp=ok(ref("Transfer")))}
    return finish("Summit Inventory & Operations Service", "Products, categories, warehouses, stock levels, adjustments and transfers for Summit.",
                  "3.0.0", "/apis/operations-service/v1", p, schemas)

def finish(title, desc, ver, server, paths, schemas):
    comps = {k: dict(v) for k, v in COMMON_COMPONENTS.items()}
    comps["schemas"] = schemas
    return {"openapi": ver, "info": {"title": title, "description": desc, "version": "1.0.0"},
            "servers": [{"url": server}], "security": [{"bearerAuth": []}], "paths": paths, "components": comps}

if __name__ == "__main__":
    out = sys.argv[1]
    for name, d in (("summit-customers-API.json", protect_with_api_key(customers())), ("summit-operations-service-openapi.json", protect_with_okta(operations()))):
        json.dump(d, open(f"{out}/{name}", "w"), indent=2)
