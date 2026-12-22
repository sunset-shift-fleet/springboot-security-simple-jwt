package com.app.springboot;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertSame;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import javax.servlet.ServletException;

import org.junit.Test;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.MockMvcRequestBuilders;
import org.springframework.test.web.servlet.result.MockMvcResultMatchers;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import com.app.springboot.controller.ApplicationController;
import com.app.springboot.controller.LoginController;
import com.app.springboot.handler.JWTFilter;
import com.app.springboot.model.ApiToken;
import com.app.springboot.model.Client;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.MalformedJwtException;
import io.jsonwebtoken.SignatureAlgorithm;

public class CharacterizationTests {

	private static final String KEY = "123#&*zcvAWEE999";

	private String tokenFor(String name) {
		Client c = new Client();
		c.setClientName(name);
		return new LoginController().login(c).getBody().getToken();
	}

	// ---- Client / ApiToken ----

	@Test
	public void clientAccessors() {
		Client c = new Client();
		assertEquals(0, c.getClientId());
		assertNull(c.getClientName());
		assertNull(c.getPasswordTxt());
		c.setClientId(7);
		c.setClientName("bob");
		c.setPasswordTxt("pw");
		assertEquals(7, c.getClientId());
		assertEquals("bob", c.getClientName());
		assertEquals("pw", c.getPasswordTxt());
	}

	@Test
	public void apiTokenAccessors() {
		ApiToken t = new ApiToken("abc");
		assertEquals("abc", t.getToken());
		t.setToken("def");
		assertEquals("def", t.getToken());
		assertNull(new ApiToken(null).getToken());
	}

	// ---- ApplicationController ----

	@Test
	public void applicationControllerMessage() {
		assertEquals("Welcome!, you are secured", new ApplicationController().verifyApplicationAccess());
	}

	@Test
	public void applicationControllerViaMvc() throws Exception {
		MockMvc mvc = MockMvcBuilders.standaloneSetup(new ApplicationController()).build();
		mvc.perform(MockMvcRequestBuilders.get("/secured/app")).andExpect(MockMvcResultMatchers.status().isOk())
				.andExpect(MockMvcResultMatchers.content().string("Welcome!, you are secured"));
	}

	// ---- LoginController ----

	@Test
	public void loginReturnsOkWithVerifiableToken() {
		Client c = new Client();
		c.setClientName("alice");
		ResponseEntity<ApiToken> r = new LoginController().login(c);
		assertEquals(HttpStatus.OK, r.getStatusCode());
		Claims claims = Jwts.parser().setSigningKey(KEY).parseClaimsJws(r.getBody().getToken()).getBody();
		assertEquals("alice", claims.getSubject());
		assertEquals("user", claims.get("roles"));
		assertNotNull(claims.getIssuedAt());
		assertNull(claims.getExpiration());
	}

	@Test
	public void loginIgnoresPassword() {
		Client c = new Client();
		c.setClientName("alice");
		c.setPasswordTxt("anything");
		assertEquals("alice", Jwts.parser().setSigningKey(KEY)
				.parseClaimsJws(new LoginController().login(c).getBody().getToken()).getBody().getSubject());
	}

	@Test
	public void loginWithNullNameHasNoSubject() {
		String token = new LoginController().login(new Client()).getBody().getToken();
		assertNull(Jwts.parser().setSigningKey(KEY).parseClaimsJws(token).getBody().getSubject());
	}

	@Test
	public void loginViaMvc() throws Exception {
		MockMvc mvc = MockMvcBuilders.standaloneSetup(new LoginController()).build();
		mvc.perform(MockMvcRequestBuilders.post("/login").contentType(MediaType.APPLICATION_JSON)
				.content("{\"clientName\":\"carol\",\"clientId\":3,\"passwordTxt\":\"x\"}"))
				.andExpect(MockMvcResultMatchers.status().isOk())
				.andExpect(MockMvcResultMatchers.jsonPath("$.token").isNotEmpty());
	}

	// ---- JWTFilter ----

	@Test
	public void filterMissingHeaderThrows() throws Exception {
		try {
			new JWTFilter().doFilter(new MockHttpServletRequest(), new MockHttpServletResponse(),
					new MockFilterChain());
			fail();
		} catch (ServletException e) {
			assertEquals("401 - UNAUTHORIZED", e.getMessage());
		}
	}

	@Test
	public void filterNonBearerHeaderThrows() throws Exception {
		MockHttpServletRequest req = new MockHttpServletRequest();
		req.addHeader("authorization", "Basic abc");
		try {
			new JWTFilter().doFilter(req, new MockHttpServletResponse(), new MockFilterChain());
			fail();
		} catch (ServletException e) {
			assertEquals("401 - UNAUTHORIZED", e.getMessage());
		}
	}

	@Test
	public void filterBadSignatureThrows() throws Exception {
		String bad = Jwts.builder().setSubject("x").signWith(SignatureAlgorithm.HS256, "other-key").compact();
		MockHttpServletRequest req = new MockHttpServletRequest();
		req.addHeader("authorization", "Bearer " + bad);
		try {
			new JWTFilter().doFilter(req, new MockHttpServletResponse(), new MockFilterChain());
			fail();
		} catch (ServletException e) {
			assertEquals("401 - UNAUTHORIZED", e.getMessage());
		}
	}

	@Test
	public void filterMalformedTokenPropagatesJwtException() throws Exception {
		MockHttpServletRequest req = new MockHttpServletRequest();
		req.addHeader("authorization", "Bearer notatoken");
		try {
			new JWTFilter().doFilter(req, new MockHttpServletResponse(), new MockFilterChain());
			fail();
		} catch (MalformedJwtException e) {
			// not wrapped in ServletException
		}
	}

	@Test
	public void filterValidTokenSetsClaimsAndContinues() throws Exception {
		MockHttpServletRequest req = new MockHttpServletRequest();
		req.addHeader("authorization", "Bearer " + tokenFor("dave"));
		MockHttpServletResponse res = new MockHttpServletResponse();
		MockFilterChain chain = new MockFilterChain();
		new JWTFilter().doFilter(req, res, chain);
		Claims claims = (Claims) req.getAttribute("claims");
		assertEquals("dave", claims.getSubject());
		assertSame(req, chain.getRequest());
		assertSame(res, chain.getResponse());
	}

	@Test
	public void filterHeaderLookupIsCaseInsensitiveButPrefixIsCaseSensitive() throws Exception {
		MockHttpServletRequest req = new MockHttpServletRequest();
		req.addHeader("Authorization", "bearer " + tokenFor("dave"));
		try {
			new JWTFilter().doFilter(req, new MockHttpServletResponse(), new MockFilterChain());
			fail();
		} catch (ServletException e) {
			assertTrue(e.getMessage().startsWith("401"));
		}
	}

	// ---- Application ----

	@Test
	public void applicationMainStartsContext() {
		Application.main(new String[] { "--spring.main.web-application-type=none", "--spring.main.banner-mode=off" });
	}
}
