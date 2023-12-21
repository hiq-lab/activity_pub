# SPDX-License-Identifier: AGPL-3.0-only

defmodule ActivityPub.Federator.WebFinger do
  @moduledoc """
  Serves and fetches data (mainly actor URI) necessary for federation when only the username and host is known.
  """

  alias ActivityPub.Actor
  alias ActivityPub.Federator.HTTP
  alias ActivityPub.Federator.Publisher

  import Untangle

  def base_url(account) do
    host =
      with [_name, domain] <- String.split(account, "@") do
        domain
      else
        _e ->
          uri = URI.parse(account)
          if uri.port not in [80, 443], do: "#{uri.host}:#{uri.port}", else: uri.host
      end

    if String.starts_with?(host, "localhost"),
      do: "http://#{host}",
      else: "https://#{host}"
  end

  @doc """
  Fetches webfinger data for an account given in "@username@domain.tld" format.
  """
  def finger(account) do
    account = String.trim_leading(account, "@")

    address = "#{base_url(account)}/.well-known/webfinger?resource=acct:#{account}"

    with uri <- URI.parse(address),
         {:ok, nil} <- ActivityPub.MRF.SimplePolicy.check_reject(uri),
         response <-
           HTTP.get(
             address,
             [{"Accept", "application/jrd+json"}]
           ),
         {:ok, %{status: status, body: body}} when status in 200..299 <-
           response,
         {:ok, doc} <- Jason.decode(body) do
      webfinger_from_json(doc)
    else
      {:error, {:options, :incompatible, [verify: :verify_peer, cacerts: :undefined]}} ->
        error("No SSL certificates available")

      {:error, e} when is_binary(e) ->
        error(e)

      e ->
        error(e, "Could not finger #{account}")
        {:error, e}
    end
  end

  @doc """
  Serves a webfinger response for the requested username.
  """
  def output("acct:" <> resource, format), do: output(resource, format)

  def output(resource, format) do
    host = ActivityPub.domain()
    url_host = URI.parse(ActivityPub.Web.base_url()).host

    regex = ~r/(?<username>[a-z0-9A-Z_\.-=]+)@(#{host}|#{url_host})/

    with %{"username" => username} <-
           Regex.named_captures(
             regex,
             resource
           ) ||
             Regex.named_captures(~r/(?<username>[a-z0-9A-Z_\.-]+)/, resource),
         {:ok, actor} <- Actor.get_cached(username: username) do
      {:ok, represent_user(actor, format)}
    else
      _ ->
        {:error, "Could not find such a user"}
    end
  end

  defp gather_links(actor) do
    [
      %{
        "rel" => "http://webfinger.net/rel/profile-page",
        "type" => "text/html",
        "href" => actor.data["id"]
      }
    ] ++ Publisher.gather_webfinger_links(actor)
  end

  @doc """
  Formats gathered data into a JRD format.
  """
  def represent_user(actor, :json) do
    host = ActivityPub.domain()

    %{
      "subject" => "acct:#{actor.data["preferredUsername"]}@#{host}",
      "aliases" => [actor.data["id"]],
      "links" => gather_links(actor)
    }
  end

  @doc """
  Formats gathered data into an XML format.
  """
  def represent_user(actor, :xml) do
    host = ActivityPub.domain()

    links =
      gather_links(actor)
      |> Enum.map(fn link -> {:Link, link} end)

    {
      :XRD,
      %{xmlns: "http://docs.oasis-open.org/ns/xri/xrd-1.0"},
      [
        {:Subject, "acct:#{actor.data["preferredUsername"]}@#{host}"},
        {:Alias, actor.data["id"]}
      ] ++ links
    }
    |> ActivityPub.XmlBuilder.to_doc()
  end

  def webfinger_from_json(doc) do
    data =
      Enum.reduce(doc["links"], %{"subject" => doc["subject"]}, fn link, data ->
        case {link["type"], link["rel"]} do
          {"application/activity+json", "self"} ->
            Map.put(data, "id", link["href"])

          {"application/ld+json; profile=\"https://www.w3.org/ns/activitystreams\"", "self"} ->
            Map.put(data, "id", link["href"])

          {_, "magic-public-key"} ->
            "data:application/magic-public-key," <> magic_key = link["href"]
            Map.put(data, "magic_key", magic_key)

          {"application/atom+xml", "http://schemas.google.com/g/2010#updates-from"} ->
            Map.put(data, "topic", link["href"])

          {_, "salmon"} ->
            Map.put(data, "salmon", link["href"])

          {_, "http://ostatus.org/schema/1.0/subscribe"} ->
            Map.put(data, "subscribe_address", link["template"])

          _ ->
            warn(link["type"], "Unhandled webfinger link type")
            data
        end
      end)

    {:ok, data}
  end
end
