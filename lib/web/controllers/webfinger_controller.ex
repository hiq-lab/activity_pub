# SPDX-License-Identifier: AGPL-3.0-only

defmodule ActivityPub.Web.WebFingerController do
  use ActivityPub.Web, :controller

  alias ActivityPub.Federator.WebFinger

  @limit_num Application.compile_env(:activity_pub, __MODULE__, 20)
  @limit_ms Application.compile_env(:activity_pub, __MODULE__, 5_000)

  plug ActivityPub.Web.Plugs.SetFormatPlug
  plug Hammer.Plug,
    rate_limit: {"activity_pub_api", @limit_ms, @limit_num},
    by: :ip,
    # when_nil: :raise,
    on_deny: &ActivityPub.Web.rate_limit_reached/2

  # when action == :object

  def webfinger(%{assigns: %{format: format}} = conn, %{"resource" => resource})
      when format in ["json", "jrd+json", "activity+json", "ld+json"] do
    with {:ok, response} <- WebFinger.output(resource, :json) do
      json(conn, response)
    else
      _e ->
        conn
        |> put_status(404)
        |> json("Could not find user")
    end
  end

  def webfinger(%{assigns: %{format: format}} = conn, %{"resource" => resource})
      when format in ["xml", "xrd+xml"] do
    with {:ok, response} <- WebFinger.output(resource, :xml) do
      conn
      |> put_resp_content_type("application/xrd+xml")
      |> send_resp(200, response)
    else
      _e ->
        send_resp(conn, 404, "Couldn't find user")
    end
  end

  def webfinger(conn, _params), do: send_resp(conn, 400, "Bad Request")
end
