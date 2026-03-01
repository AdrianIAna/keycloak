/*
 * Copyright 2026 Red Hat, Inc. and/or its affiliates
 * and other contributors as indicated by the @author tags.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.keycloak.services.resources.account;

import java.util.List;
import java.util.stream.Stream;

import jakarta.ws.rs.BadRequestException;
import jakarta.ws.rs.DefaultValue;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.QueryParam;
import jakarta.ws.rs.core.MediaType;

import org.keycloak.events.EventQuery;
import org.keycloak.events.EventStoreProvider;
import org.keycloak.events.EventType;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.models.utils.ModelToRepresentation;
import org.keycloak.representations.idm.EventRepresentation;
import org.keycloak.services.managers.Auth;
import org.keycloak.services.util.DateUtil;

import org.jboss.resteasy.reactive.NoCache;

/**
 * Sub-resource for user event log in the Account REST API.
 *
 * Returns the authenticated user's own authentication events (LOGIN,
 * LOGOUT, LOGIN_ERROR, etc.) from the realm's event store. Events are
 * always scoped to the authenticated user — there is no way to query
 * other users' events through this endpoint.
 *
 * @author Adrian Ana
 */
public class EventResource {

    private final KeycloakSession session;
    private final Auth auth;
    private final RealmModel realm;
    private final UserModel user;

    public EventResource(KeycloakSession session, Auth auth) {
        this.session = session;
        this.auth = auth;
        this.realm = auth.getRealm();
        this.user = auth.getUser();
    }

    /**
     * Get the authenticated user's authentication events.
     *
     * @param types     Optional event type filter (e.g., LOGIN, LOGOUT, LOGIN_ERROR)
     * @param client    Optional client ID filter
     * @param dateFrom  Optional start date (yyyy-MM-dd or epoch millis)
     * @param dateTo    Optional end date (yyyy-MM-dd or epoch millis)
     * @param ipAddress Optional IP address filter
     * @param first     Pagination offset (default 0)
     * @param max       Maximum results (default 100, capped at 1000)
     * @return Stream of EventRepresentation for the authenticated user
     */
    @GET
    @Produces(MediaType.APPLICATION_JSON)
    @NoCache
    public Stream<EventRepresentation> getEvents(
            @QueryParam("type") List<String> types,
            @QueryParam("client") String client,
            @QueryParam("dateFrom") String dateFrom,
            @QueryParam("dateTo") String dateTo,
            @QueryParam("ipAddress") String ipAddress,
            @QueryParam("first") @DefaultValue("0") Integer first,
            @QueryParam("max") @DefaultValue("100") Integer max) {

        EventStoreProvider eventStore = session.getProvider(EventStoreProvider.class);
        if (eventStore == null) {
            return Stream.empty();
        }

        EventQuery query = eventStore.createQuery()
                .realm(realm.getId())
                .user(user.getId())
                .orderByDescTime();

        if (types != null && !types.isEmpty()) {
            try {
                EventType[] t = new EventType[types.size()];
                for (int i = 0; i < t.length; i++) {
                    t[i] = EventType.valueOf(types.get(i));
                }
                query.type(t);
            } catch (IllegalArgumentException e) {
                throw new BadRequestException("Invalid value for 'type'");
            }
        }

        if (client != null) {
            query.client(client);
        }

        if (dateFrom != null) {
            try {
                query.fromDate(DateUtil.toStartOfDay(dateFrom));
            } catch (Throwable t) {
                throw new BadRequestException("Invalid value for 'dateFrom', expected format is yyyy-MM-dd or an Epoch timestamp");
            }
        }

        if (dateTo != null) {
            try {
                query.toDate(DateUtil.toEndOfDay(dateTo));
            } catch (Throwable t) {
                throw new BadRequestException("Invalid value for 'dateTo', expected format is yyyy-MM-dd or an Epoch timestamp");
            }
        }

        if (ipAddress != null) {
            query.ipAddress(ipAddress);
        }

        query.firstResult(Math.max(first, 0));
        query.maxResults(Math.min(Math.max(max, 0), 1000));

        return query.getResultStream().map(ModelToRepresentation::toRepresentation);
    }
}
